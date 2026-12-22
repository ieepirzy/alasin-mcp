# SPDX-License-Identifier: Apache-2.0
"""The MCP server Tyyni's response budget gate measures (.tyyni/mcp-budget.json,
qa/mcp-budget/contract.json), over the test suite's fake Forgejo.

It serves the real app (``build_app``) on 127.0.0.1 with the fakes the tests
use (tests/harness.py: FakeForgejo, an in-memory store, a static bearer), seeded
with the largest data each tool realistically meets: a tenant with many
repositories with long descriptions, a repository with many work branches, a
large folder, long and escape-heavy files, a binary file, a branch whose diff
is far over any budget, many build statuses and a pull request with failed
checks. Every tool but whoami and begin_change needs a session, so one is
created up front under a fixed id the cases name.

No network and no credential: Forgejo and the proposal service are in-process
fakes, and the bearer is a fixed fixture value given by the CI job.

    PYTHONPATH=. uv run python ci/mcp_budget_server.py   # serves until stopped
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
from starlette.applications import Starlette

from alasin_mcp.app import build_app
from alasin_mcp.auth import Principal, StaticTokenVerifier
from alasin_mcp.config import GitAccessConfig, PreviewsConfig, ProposalsConfig, SecretRef
from tests.harness import FakeForgejo, FakeRepo, fake_services, tenant

HOST = "forgejo.budget.invalid"
TENANT = "budget"
SUBJECT = "budget-ci"
SESSION = "ws_budget-ci-fixture-session"
REPO = "acme/site"
OWNED = "lane/budget-owned"
PORT = 8765
# Fixture values, not credentials: every service here is a fake.
FORGEJO_TOKEN_ENV = "ALASIN_BUDGET_FORGEJO_TOKEN"  # noqa: S105 - a variable's name
PROPOSALS_SECRET_ENV = "ALASIN_BUDGET_PROPOSALS_SECRET"  # noqa: S105 - a variable's name

REPOS = 120  # repositories the tenant's pattern admits
BRANCHES = 600  # work branches in one repository
FOLDER = 700  # entries in one folder
COMMITS = 130  # commits on the diffed branch
DIFF_FILES = 60  # files the diffed branch changes
STATUSES = 45  # build statuses on one commit
FAILED_CHECKS = 15  # failed upstream checks
# Characters JSON escapes, a control character at six bytes each.
ESCAPES = '"\\\t\x01\x1f'
LONG = "Muuttopalvelut, varastointi ja pakkaus – ääkköset ja “lainausmerkit” "


def _text(n: int) -> str:
    return (LONG * (n // len(LONG) + 1))[:n]


def world() -> FakeForgejo:
    main = {
        "README.md": ((_text(90) + "\n") * 4000).encode(),
        "escapes.txt": ((ESCAPES * 20 + "\n") * 6000).encode(),
        "one-line.txt": ("ä" * 400_000).encode(),
        "logo.bin": bytes(range(256)) * 2000,
    }
    for i in range(FOLDER):
        main[f"pages/{'sivu-' + _text(60).replace(' ', '-').replace(',', '')}-{i:04d}.html"] = b"x"
    work = dict(main)
    for i in range(DIFF_FILES):
        work[f"src/module_{i:03d}.py"] = ((ESCAPES * 10 + _text(60) + "\n") * 800).encode()
    branches: dict[str, dict[str, bytes]] = {
        "main": main,
        "lane/budget-diff": work,
        # The caller's own work branch: the write tools succeed on it.
        OWNED: dict(main),
    }
    for i in range(BRANCHES):
        branches[f"lane/{_text(40).replace(' ', '-').replace(',', '').lower()}-{i:04d}"] = main
    site = FakeRepo(branches=branches, protected={"main"})
    site.compare = {
        "commits": [
            {
                "sha": f"{i + 1:040x}",
                "commit": {"message": (_text(70) + "\n" + ESCAPES * 40 + "\n") * 8},
                "parents": [{"sha": f"{i:040x}" if i else "b" * 40}],
            }
            for i in range(COMMITS)
        ],
        "files": [
            {"filename": f"src/module_{i:03d}.py", "status": "added"} for i in range(DIFF_FILES)
        ],
        "total_commits": COMMITS,
    }
    site.statuses["1" * 40] = [
        {
            "context": f"ci / {_text(150)} {i}",
            "status": "failure" if i % 3 else "success",
            "description": _text(400),
            "target_url": f"https://ci.budget.invalid/{_text(450).replace(' ', '-')}/{i}",
        }
        for i in range(STATUSES)
    ]
    repos: dict[str, FakeRepo] = {REPO: site}
    for i in range(REPOS - 1):
        repos[f"acme/repository-{i:03d}"] = FakeRepo(branches={"main": {}})
    fake = FakeForgejo()
    fake.add_host(HOST, os.environ[FORGEJO_TOKEN_ENV], "budget-bot", repos)
    # Forgejo's own description field, filled to GitHub's 350-character limit
    # (the lane's repositories mirror GitHub's).
    original = fake._handle

    def handle(request: httpx.Request) -> httpx.Response:
        response = original(request)
        if request.url.path.endswith("/user/repos") and response.status_code == 200:
            items = response.json()
            for item in items:
                item["description"] = _text(350)
            return httpx.Response(200, json=items)
        return response

    fake._handle = handle  # type: ignore[method-assign]
    return fake


class _Proposer:
    """The proposal service: a pull request whose checks failed, every
    field at its longest."""

    def handle(self, request: httpx.Request) -> httpx.Response:
        if not request.url.path.endswith("/status"):
            # The largest answer to a proposal: refused, with every reason
            # the service may give at its longest.
            return httpx.Response(
                422,
                json={"refused": [f"{i}: {_text(400)} \x1b[31m{ESCAPES}" for i in range(25)]},
            )
        check: dict[str, Any] = {
            "conclusion": "failure",
            "title": _text(400),
            "summary": "\x1b[31m" + _text(700),
            "details_url": "https://github.com/acme/site/actions/runs/1/" + "j" * 600,
            "annotations": [
                {"path": "src/" + _text(350), "line": 10_000 + j, "message": _text(400)}
                for j in range(8)
            ],
        }
        return httpx.Response(
            200,
            json={
                "proposed": True,
                "pull_request": "https://github.com/acme/site/pull/7",
                "number": 7,
                "state": "open",
                "draft": False,
                "head_sha": "1" * 40,
                "review": "changes_requested",
                "checks": "failure",
                "failed_checks": [
                    {**check, "name": f"{_text(250)} {i}"} for i in range(FAILED_CHECKS)
                ],
                "failed_checks_truncated": False,
            },
        )


def build(token: str) -> Starlette:
    """The app, its world seeded and the fixture session created."""
    os.environ.setdefault(FORGEJO_TOKEN_ENV, "budget-fixture-forgejo-token")
    os.environ.setdefault(PROPOSALS_SECRET_ENV, "budget-fixture-proposals-secret-0123456789")
    fake = world()
    t = tenant(
        TENANT,
        f"https://{HOST}",
        FORGEJO_TOKEN_ENV,
        repos=("acme/*",),
        branch_prefix="lane/",
        branch_owners=True,
        rate_limit_per_minute=0,
        proposals=ProposalsConfig(
            url="http://proposer.budget.invalid:8081/v1/proposals",
            secret=SecretRef(env=PROPOSALS_SECRET_ENV),
        ),
        git_access=GitAccessConfig(public_url="https://alasin.budget.invalid"),
        previews=PreviewsConfig(
            base_url="https://previews.budget.invalid/p/",
            upload_context="ci / upload (push)",
        ),
    )
    services = fake_services(fake, [t], proposal_transport=httpx.MockTransport(_Proposer().handle))
    services.store.reserve_branch(TENANT, REPO, OWNED, SUBJECT, 86400)
    services.store.confirm_branch(TENANT, REPO, OWNED, SUBJECT)
    created = services.store.create_session(TENANT, SUBJECT, "0" * 32, "0" * 16, "budget", 86400)
    # The cases name the session; ids are otherwise random.
    services.store._q(
        "UPDATE sessions SET session_id = ? WHERE session_id = ?", (SESSION, created.session_id)
    )
    principal = Principal(
        TENANT,
        SUBJECT,
        "Budget Fixture " + _text(60),
        "budget-fixture@example.com",
        claims={"groups": [f"/lane/{_text(80)}-{i}" for i in range(20)]},
        email_verified=True,
    )
    return build_app(services, _Principals(token, principal))


class _Principals:
    def __init__(self, token: str, principal: Principal):
        self._verifier = StaticTokenVerifier([(token, TENANT, SUBJECT)])
        self._principal = principal

    async def verify(self, token: str) -> Principal | None:
        return self._principal if await self._verifier.verify(token) else None


def main() -> None:
    import uvicorn

    token = os.environ.get("ALASIN_BUDGET_TOKEN", "")
    if len(token) < 16:
        raise SystemExit("ALASIN_BUDGET_TOKEN (the fixture bearer, 16+ characters) is not set")
    port = int(os.environ.get("ALASIN_BUDGET_PORT", PORT))
    print(json.dumps({"serving": f"http://127.0.0.1:{port}/mcp"}), flush=True)
    uvicorn.run(build(token), host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
