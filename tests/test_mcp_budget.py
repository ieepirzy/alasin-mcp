# SPDX-License-Identifier: Apache-2.0
"""The cases Tyyni's MCP response budget gate measures (.tyyni/mcp-budget.json)
run here too, against the same seeded server (ci/mcp_budget_server.py): every
tool has a case, each case behaves as declared (a result, or an error), and
each response fits the gate's budget, measured as the gate measures it
(characters of the text blocks, and of structuredContent as compact JSON).
A tool with a dated `budget` exemption in qa/mcp-budget/contract.json is
reported, not failed, until its date."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from ci.mcp_budget_server import build
from tests.harness import CALL_TIMEOUT, list_tools, serve

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / ".tyyni/mcp-budget.json").read_text())
CONTRACT = json.loads((ROOT / "qa/mcp-budget/contract.json").read_text())
SERVER = CONFIG["servers"][0]
CASES = SERVER["cases"]
TOKEN = "budget-fixture-bearer-for-tests"
# Tyyni's claude_code profile, the smaller of the gate's two.
BUDGET, ERROR_BUDGET = 40_000, 10_000


def _exempt_until(tool: str) -> dt.date | None:
    params = CONTRACT["criteria"][0]["check"]["params"]
    for item in params.get("exempt", []):
        if item["tool"] in (tool, f"{SERVER['name']}/{tool}") and item["rule"] == "budget":
            return dt.date.fromisoformat(item["until"])
    return None


@pytest.fixture(scope="module")
def url() -> Iterator[str]:
    with serve(build(TOKEN)) as u:
        yield u


async def _call(url: str, tool: str, arguments: dict[str, Any]) -> tuple[bool, int, int]:
    with anyio.fail_after(CALL_TIMEOUT * 2):
        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {TOKEN}"}, timeout=CALL_TIMEOUT
        ) as http:
            async with streamable_http_client(url, http_client=http) as (read, write, *_):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    r = await session.call_tool(tool, arguments)
    text = sum(len(getattr(c, "text", "") or "") for c in r.content)
    structured = r.structured_content
    size = (
        len(json.dumps(structured, ensure_ascii=False, separators=(",", ":")))
        if structured is not None
        else 0
    )
    return bool(r.is_error), text, size


async def test_every_tool_has_a_case(url: str) -> None:
    listed = {t.name for t in await list_tools(url, TOKEN)}
    assert listed == {c["tool"] for c in CASES}


@pytest.mark.parametrize("case", CASES, ids=[f"{c['tool']}-{c['id']}" for c in CASES])
async def test_case_behaves_as_declared_and_fits(url: str, case: dict[str, Any]) -> None:
    is_error, text, structured = await _call(url, case["tool"], case["arguments"])
    size = max(text, structured)
    limit = ERROR_BUDGET if is_error else BUDGET
    print(
        f"\nmcp-budget {case['tool']}/{case['id']}: text={text} structured={structured} "
        f"error={is_error} {size / limit:.0%} of {limit}"
    )
    assert is_error == bool(case.get("expect_error")), (case, is_error)
    until = _exempt_until(case["tool"])
    if size > limit and until is not None and until >= dt.date.today():
        # Reported, not skipped: CI fails any skipped test.
        print(f"mcp-budget WARN: over budget ({size} > {limit}), exempt until {until}")
        return
    assert size <= limit
