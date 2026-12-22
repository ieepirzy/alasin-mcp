# SPDX-License-Identifier: Apache-2.0
"""Every tool result stays under a client's limit, measured as it goes on the
wire (JSON, sent twice: as text and as structuredContent), and anything cut
can be read on until the file is whole."""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from alasin_mcp.app import build_app
from alasin_mcp.audit import MemoryAuditSink
from alasin_mcp.auth import Principal
from alasin_mcp.tools import (
    MAX_DIFF_COMMITS,
    MAX_FOLDER_ENTRIES,
    RESULT_BUDGET,
    _decode_text,
    _line_window,
    _split_lines,
)
from tests.harness import FakeForgejo, FakeRepo, ToolResult, call_tool, fake_services, serve, tenant

pytestmark = pytest.mark.anyio

HOST, TOKEN = "forgejo.example.com", "forgejo-token"
WIRE_LIMIT = 60_000  # both copies together
# Every character JSON escapes, a control character at six bytes each.
ESCAPES = '"\\\t\x01\x1f'


class Principals:
    def __init__(self, table: dict[str, Principal]):
        self.table = table

    async def verify(self, token: str) -> Principal | None:
        return self.table.get(token)


PERSON = Principal("t", "person", "Jane Person", "jane@example.com", email_verified=True)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_FORGEJO", TOKEN)


@contextmanager
def world(repo: FakeRepo, **tenant_kw: Any) -> Iterator[tuple[str, MemoryAuditSink]]:
    fake = FakeForgejo()
    fake.add_host(HOST, TOKEN, "bot", {"acme/site": repo})
    sink = MemoryAuditSink()
    t = tenant("t", f"https://{HOST}", "TEST_FORGEJO", **tenant_kw)
    services = fake_services(fake, [t], sink)
    with serve(build_app(services, Principals({"p": PERSON}))) as url:
        yield url, sink


async def ok(url: str, tool: str, args: dict[str, Any]) -> ToolResult:
    r = await call_tool(url, "p", tool, args)
    assert not r.is_error, r.text
    assert r.data is not None
    return r


def wire(r: ToolResult) -> int:
    """Bytes of both copies: the text block and structuredContent."""
    return len(r.text.encode()) + len(json.dumps(r.data, ensure_ascii=False).encode())


async def sid(url: str) -> str:
    r = await ok(url, "begin_change", {})
    assert r.data is not None
    return r.data["session_id"]


async def read_all(url: str, s: str, path: str) -> tuple[bytes, int]:
    """Follow next_start_line / next_offset, then next_byte_offset, to the
    end; the file and the call count."""
    base: dict[str, Any] = {"session_id": s, "repo": "acme/site", "path": path}
    args = dict(base)
    got, calls = b"", 0
    while True:
        r = await ok(url, "read_file", args)
        assert r.data is not None
        calls += 1
        assert wire(r) <= WIRE_LIMIT, wire(r)
        d = r.data
        if d.get("next_byte_offset") is not None or "byte_offset" in d:
            got += (
                base64.b64decode(d["content"])
                if d["encoding"] == "base64"
                else d["content"].encode()
            )
            if d.get("next_byte_offset") is None:
                return got, calls
            # A cut part says so, and how to go on.
            assert d["truncated"] is True and "byte_offset" in d["note"]
            assert len(got) == d["next_byte_offset"]
            args = {**base, "byte_offset": d["next_byte_offset"], "sha": d["sha"]}
            continue
        if d["encoding"] == "base64":
            got += base64.b64decode(d["content"])
            if d["next_offset"] is None:
                return got, calls
            args["offset"] = d["next_offset"]
        else:
            got += d["content"].encode()
            assert d["truncated"] is (d["next_start_line"] is not None)
            if d["next_start_line"] is None:
                return got, calls
            args["start_line"], args["offset"] = d["next_start_line"], d["next_offset"] or 0


@pytest.mark.parametrize(
    "content",
    [
        (ESCAPES * 4 + "\n") * 3000,  # escape-heavy lines
        ("x" * 99 + "\n") * 2000,  # plain lines
        "ä" * 100_000,  # one 200 KB line of two-byte characters
        "a" + ESCAPES * 40_000,  # one line, escape-heavy
        "a\r\nb\fc d\n" * 5000,  # CRLF and characters splitlines would split on
    ],
)
async def test_any_text_file_reads_back_exactly_within_the_wire_limit(content: str) -> None:
    data = content.encode()
    with world(FakeRepo(branches={"main": {"f.txt": data}})) as (url, _):
        got, calls = await read_all(url, await sid(url), "f.txt")
    assert got == data and calls >= 2


@pytest.mark.parametrize("ranges", [True, False], ids=["range", "no-range"])
@pytest.mark.parametrize(
    "content",
    [
        (("ä" * 30 + ESCAPES * 4 + "\n") * 2500).encode(),  # text past the read limit
        bytes(range(256)) * 400,  # binary past the read limit
    ],
    ids=["text", "binary"],
)
async def test_a_file_past_the_read_limit_reads_on_by_byte(content: bytes, ranges: bool) -> None:
    repo = FakeRepo(branches={"main": {"f": content}}, ranges=ranges)
    with world(repo, max_file_bytes=40_000) as (url, _):
        got, calls = await read_all(url, await sid(url), "f")
    assert len(content) > 40_000 and got == content and calls >= 3


async def test_a_blob_forgejo_will_not_return_reads_by_byte() -> None:
    data = ("ä" * 40 + "\n").encode() * 2000
    repo = FakeRepo(branches={"main": {"big.txt": data}}, null_content={"big.txt"})
    with world(repo) as (url, _):
        got, calls = await read_all(url, await sid(url), "big.txt")
    assert got == data and calls >= 3


async def test_byte_offsets_it_did_not_give_are_refused() -> None:
    with world(FakeRepo(branches={"main": {"f": b"abc\n"}})) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "path": "f"}
        for bad in ({"byte_offset": 4}, {"byte_offset": 1, "start_line": 2}):
            r = await call_tool(url, "p", "read_file", {**base, **bad})
            assert r.is_error, bad


async def test_a_binary_file_reads_back_exactly_in_parts() -> None:
    data = bytes(range(256)) * 400  # ~100 KB, NUL bytes: binary
    with world(FakeRepo(branches={"main": {"b.bin": data}})) as (url, _):
        got, calls = await read_all(url, await sid(url), "b.bin")
    assert got == data and calls >= 3


async def test_lines_are_counted_on_newlines_only() -> None:
    with world(FakeRepo(branches={"main": {"f.txt": b"a\fb\nc d\n", "e.txt": b""}})) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site"}
        r = await ok(url, "read_file", {**base, "path": "f.txt", "start_line": 2})
        assert r.data is not None
        assert r.data["total_lines"] == 2 and r.data["content"] == "c d\n"
        # An empty file has no line 2, like any other file has no line past its end.
        empty = await ok(url, "read_file", {**base, "path": "e.txt"})
        assert empty.data is not None and empty.data["total_lines"] == 0
        for bad in ({"start_line": 2}, {"offset": 1}):
            r = await call_tool(url, "p", "read_file", {**base, "path": "e.txt", **bad})
            assert r.is_error
        r = await call_tool(url, "p", "read_file", {**base, "path": "f.txt", "start_line": 3})
        assert r.is_error


async def test_list_folder_caps_entries_and_says_so() -> None:
    files = {f"many/{'n' * 40}{i:04d}.js": b"x" for i in range(MAX_FOLDER_ENTRIES + 100)}
    with world(FakeRepo(branches={"main": files})) as (url, _):
        s = await sid(url)
        r = await ok(url, "list_folder", {"session_id": s, "repo": "acme/site", "path": "many"})
    assert r.data is not None
    assert r.data["total_entries"] == MAX_FOLDER_ENTRIES + 100 and r.data["truncated"] is True
    assert 0 < len(r.data["entries"]) <= MAX_FOLDER_ENTRIES
    assert r.data["next_cursor"].startswith(f"{len(r.data['entries'])}.")
    assert wire(r) <= WIRE_LIMIT


async def read_pages(url: str, tool: str, args: dict[str, Any], key: str) -> tuple[list, int]:
    """Follow next_cursor to the end; every entry and the page count."""
    got: list[Any] = []
    pages = 0
    while True:
        r = await ok(url, tool, args)
        assert r.data is not None
        pages += 1
        assert wire(r) <= WIRE_LIMIT, (tool, wire(r))
        got.extend(r.data[key])
        if r.data["next_cursor"] is None:
            return got, pages
        args = {**args, "cursor": r.data["next_cursor"]}


LONG = "Muuttopalvelut – “lainausmerkit” ja " + ESCAPES


async def test_list_branches_pages_every_branch_within_the_limit() -> None:
    names = [f"lane/{LONG.replace(' ', '-')}{'x' * 60}-{i:04d}" for i in range(700)]
    repo = FakeRepo(branches={"main": {}, **{n: {} for n in names}})
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site"}
        got, pages = await read_pages(url, "list_branches", base, "branches")
        assert sorted(b["name"] for b in got) == sorted(["main", *names]) and pages >= 2
        small = await ok(url, "list_branches", {**base, "limit": 3})
        assert small.data is not None
        assert len(small.data["branches"]) == 3 and small.data["next_cursor"].startswith("3.")
        assert small.data["total_branches"] == 701
        key = small.data["next_cursor"].partition(".")[2]
        # A size-cut page says more follows, like one cut by limit.
        first = await ok(url, "list_branches", base)
        assert first.data is not None and len(first.data["branches"]) < 500
        assert first.data["next_cursor"] is not None
        for bad in ("abc", "-1", "3", f"701.{key}", f"-1.{key}", f"3.{key[:-1]}"):
            r = await call_tool(url, "p", "list_branches", {**base, "cursor": bad})
            assert r.is_error, bad
        for bad_limit in (0, 501):
            r = await call_tool(url, "p", "list_branches", {**base, "limit": bad_limit})
            assert r.is_error, bad_limit


async def test_a_cursor_is_refused_with_other_arguments() -> None:
    files = {f"{d}/{'n' * 60}{i:04d}.js": b"x" for d in ("a", "b") for i in range(900)}
    repos = {
        "acme/site": FakeRepo(
            branches={"main": files, **{f"lane/{i:04d}": files for i in range(900)}}
        ),
        "acme/other": FakeRepo(branches={"main": {}, **{f"lane/{i:04d}": {} for i in range(900)}}),
    }
    fake = FakeForgejo()
    fake.add_host(HOST, TOKEN, "bot", repos)
    services = fake_services(fake, [tenant("t", f"https://{HOST}", "TEST_FORGEJO")])
    with serve(build_app(services, Principals({"p": PERSON}))) as url:
        s = await sid(url)
        site = {"session_id": s, "repo": "acme/site"}
        folder = await ok(url, "list_folder", {**site, "path": "a"})
        assert folder.data is not None
        cursor = folder.data["next_cursor"]
        assert not (
            await call_tool(url, "p", "list_folder", {**site, "path": "a", "cursor": cursor})
        ).is_error
        for other in ({**site, "path": "b"}, {**site, "path": "a", "ref": "lane/0001"}):
            r = await call_tool(url, "p", "list_folder", {**other, "cursor": cursor})
            assert r.is_error and "these arguments" in r.text, other
        branches = await ok(url, "list_branches", {**site, "limit": 10})
        assert branches.data is not None
        cursor = branches.data["next_cursor"]
        r = await call_tool(
            url, "p", "list_branches", {"session_id": s, "repo": "acme/other", "cursor": cursor}
        )
        assert r.is_error and "these arguments" in r.text
        r = await call_tool(url, "p", "list_repos", {"session_id": s, "cursor": cursor})
        assert r.is_error


async def test_list_repos_pages_every_repository_within_the_limit() -> None:
    fake = FakeForgejo()
    repos = {
        f"acme/repository-{i:03d}": FakeRepo(branches={"main": {}}, description=LONG * 8)
        for i in range(200)
    }
    fake.add_host(HOST, TOKEN, "bot", repos)
    services = fake_services(fake, [tenant("t", f"https://{HOST}", "TEST_FORGEJO")])
    with serve(build_app(services, Principals({"p": PERSON}))) as url:
        s = await sid(url)
        got, pages = await read_pages(url, "list_repos", {"session_id": s}, "repos")
    assert sorted(r["repo"] for r in got) == sorted(repos) and pages >= 2


async def test_list_folder_pages_to_the_end() -> None:
    files = {f"many/{'n' * 40}{ESCAPES * 20}{i:04d}.js": b"x" for i in range(1200)}
    with world(FakeRepo(branches={"main": files})) as (url, _):
        s = await sid(url)
        args = {"session_id": s, "repo": "acme/site", "path": "many"}
        got, pages = await read_pages(url, "list_folder", args, "entries")
    assert sorted(e["path"] for e in got) == sorted(files) and pages >= 3


async def test_diff_branch_caps_commits_messages_and_diffs() -> None:
    commits = [
        {
            "sha": f"{i:040d}",
            "commit": {"message": ESCAPES * 500},
            "parents": [{"sha": f"{i - 1:040d}" if i else "b" * 40}],
        }
        for i in range(MAX_DIFF_COMMITS + 20)
    ]
    repo = FakeRepo(
        branches={"main": {}, "work": {"a.txt": ((ESCAPES * 30 + "\n") * 2000).encode()}},
        compare={"commits": commits, "files": [{"filename": "a.txt", "status": "added"}]},
    )
    with world(repo) as (url, _):
        s = await sid(url)
        r = await ok(url, "diff_branch", {"session_id": s, "repo": "acme/site", "branch": "work"})
    assert r.data is not None
    assert r.data["truncated"] is True and r.data["commit_count"] == MAX_DIFF_COMMITS + 20
    assert len(r.data["commits"]) <= MAX_DIFF_COMMITS
    assert wire(r) <= WIRE_LIMIT


def _big_branch(commits: int, files: int) -> tuple[FakeRepo, dict[str, str]]:
    """A branch with ``commits`` long commits and ``files`` added files whose
    diffs are each longer than one result."""
    contents = {
        f"src/m{i:03d}.py": f"# {i}\n" + (ESCAPES * 10 + "ä" * 40 + "\n") * (150 + 40 * i)
        for i in range(files)
    }
    history = [
        {
            "sha": f"{i + 1:040x}",
            "commit": {"message": f"commit {i}\n" + (ESCAPES * 50 + "\n") * (1 + i % 7)},
            "parents": [{"sha": f"{i:040x}" if i else "b" * 40}],
        }
        for i in range(commits)
    ]
    repo = FakeRepo(
        branches={"main": {}, "work": {k: v.encode() for k, v in contents.items()}},
        compare={
            "commits": history,
            "files": [{"filename": k, "status": "added"} for k in contents],
        },
    )
    return repo, contents


async def test_diff_branch_pages_reach_every_commit_file_and_diff_line() -> None:
    repo, contents = _big_branch(commits=140, files=5)
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        messages: list[str] = []
        args: dict[str, Any] = dict(base)
        while True:
            r = await ok(url, "diff_branch", args)
            assert r.data is not None and wire(r) <= WIRE_LIMIT, wire(r)
            messages += [c["message"] for c in r.data["commits"]]
            assert not any(c.get("message_truncated") for c in r.data["commits"])
            if r.data["commits_next_cursor"] is None:
                break
            args = {**base, "commits_cursor": r.data["commits_next_cursor"]}
        assert messages == [c["commit"]["message"] for c in (repo.compare or {})["commits"]]
        diffs: dict[str, str] = {}
        continued = 0
        args = dict(base)
        while True:
            r = await ok(url, "diff_branch", args)
            assert r.data is not None and wire(r) <= WIRE_LIMIT, wire(r)
            assert r.data["truncated"] is True
            for f in r.data["files"]:
                text, offset = f["diff"], f.get("diff_next_offset")
                while offset is not None:
                    part = await ok(
                        url,
                        "diff_branch",
                        {
                            **base,
                            "path": f["path"],
                            "diff_offset": offset,
                            "head_sha": r.data["head_sha"],
                        },
                    )
                    assert part.data is not None and wire(part) <= WIRE_LIMIT, wire(part)
                    text += part.data["diff"]
                    continued += 1
                    offset = part.data["diff_next_offset"]
                diffs[f["path"]] = text
            if r.data["files_next_cursor"] is None:
                break
            args = {**base, "files_cursor": r.data["files_next_cursor"]}
    # Every diff is longer than one result, so each was read on at least once.
    assert continued >= len(contents)
    assert set(diffs) == set(contents)
    for name, content in contents.items():
        expected = "".join(
            difflib.unified_diff([], _split_lines(content), f"a/{name}", f"b/{name}")
        )
        assert diffs[name] == expected, name


async def test_diff_branch_refuses_cursors_and_offsets_it_did_not_give() -> None:
    repo, _ = _big_branch(commits=3, files=2)
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        for bad in (
            {"commits_cursor": "x"},
            {"commits_cursor": "3"},
            {"files_cursor": "-1"},
            {"files_cursor": "2"},
            {"diff_offset": 5},
            {"path": "src/none.py"},
            {"path": "src/m000.py", "diff_offset": 10_000_000, "head_sha": f"{3:040x}"},
            {"path": "src/m000.py", "diff_offset": 5},
            {"message_offset": 5},
            {"commit": "f" * 40},
            {"commit": f"{1:040x}", "path": "src/m000.py"},
            {"commit": f"{1:040x}", "message_offset": 10_000_000},
        ):
            r = await call_tool(url, "p", "diff_branch", {**base, **bad})
            assert r.is_error, bad


async def test_diff_cursors_are_bound_to_the_branch_and_their_list() -> None:
    repo, _ = _big_branch(commits=140, files=3)
    repo.branches["work2"] = dict(repo.branches["work"])
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        first = await ok(url, "diff_branch", base)
        assert first.data is not None
        commits, files = first.data["commits_next_cursor"], first.data["files_next_cursor"]
        assert commits and files
        assert not (
            await call_tool(url, "p", "diff_branch", {**base, "commits_cursor": commits})
        ).is_error
        for bad in (
            {**base, "branch": "work2", "commits_cursor": commits},
            {**base, "base": "work2", "commits_cursor": commits},
            {**base, "files_cursor": commits},
            {**base, "commits_cursor": files},
        ):
            r = await call_tool(url, "p", "diff_branch", bad)
            assert r.is_error and "these arguments" in r.text, bad


async def test_a_commit_message_longer_than_a_page_is_cut_and_says_where_it_is_whole() -> None:
    repo = FakeRepo(
        branches={"main": {}, "work": {}},
        compare={
            "commits": [
                {"sha": "1" * 40, "commit": {"message": "x" * 20_000}, "parents": [{"sha": "b"}]}
            ],
            "files": [],
        },
    )
    message = "x" * 20_000
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        r = await ok(url, "diff_branch", base)
        assert r.data is not None
        (c,) = r.data["commits"]
        assert c["message_truncated"] is True and "message_offset" in c["note"]
        assert r.data["truncated"] is True and r.data["commits_next_cursor"] is None
        got, offset = c["message"], c["message_next_offset"]
        while offset is not None:
            part = await ok(
                url, "diff_branch", {**base, "commit": c["sha"], "message_offset": offset}
            )
            assert part.data is not None and wire(part) <= WIRE_LIMIT
            got += part.data["message"]
            offset = part.data["message_next_offset"]
    assert got == message


async def test_a_small_diff_is_whole() -> None:
    repo = FakeRepo(
        branches={"main": {}, "work": {"a.txt": b"hi\n"}},
        compare={
            "commits": [{"sha": "1" * 40, "commit": {"message": "m"}, "parents": [{"sha": "b"}]}],
            "files": [{"filename": "a.txt", "status": "added"}],
        },
    )
    with world(repo) as (url, _):
        s = await sid(url)
        r = await ok(url, "diff_branch", {"session_id": s, "repo": "acme/site", "branch": "work"})
    assert r.data is not None and r.data["truncated"] is False
    assert "+hi" in r.data["files"][0]["diff"]
    assert r.data["commits_next_cursor"] is None and r.data["files_next_cursor"] is None


async def test_whoami_leaves_no_trace_of_the_person_in_the_audit() -> None:
    with world(FakeRepo(branches={"main": {}})) as (url, sink):
        r = await ok(url, "whoami", {})
        assert r.data is not None and r.data["email"] == "jane@example.com"
    logged = json.dumps(sink.events)
    for value in ("jane@example.com", "Jane Person"):
        assert value not in logged
        assert hashlib.sha256(value.encode()).hexdigest() not in logged
    assert "email_sha256" not in logged and "name_sha256" not in logged


# -- the window helper, without a server ---------------------------------------------------


def test_window_never_splits_a_character() -> None:
    w = _line_window("ä" * RESULT_BUDGET, 1, 0, 0, False)
    assert set(w["content"]) == {"ä"} and w["next_offset"] == len(w["content"])


def test_a_character_split_by_the_read_limit_is_still_text() -> None:
    data = "aä".encode()[:-1]  # the read stopped inside "ä"
    assert _decode_text(data, cut=True) == "a"
    assert _decode_text(data, cut=False) is None
    assert _decode_text(b"a\x00b", cut=False) is None


def test_a_file_cut_by_the_read_limit_says_so() -> None:
    w = _line_window("a\nb\n", 1, 0, 0, True)
    assert w["truncated"] is True and w["next_start_line"] is None
    assert w["next_byte_offset"] == 4 and "byte_offset" in w["note"]


async def test_a_byte_part_of_a_file_that_changed_is_refused() -> None:
    data = bytes(range(256)) * 400
    repo = FakeRepo(branches={"main": {"f": data}}, null_content={"f"})
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "path": "f"}
        first = await ok(url, "read_file", base)
        assert first.data is not None and first.data["next_byte_offset"]
        at = {**base, "byte_offset": first.data["next_byte_offset"]}
        # Without the sha the part could come from any version.
        r = await call_tool(url, "p", "read_file", at)
        assert r.is_error and "needs sha" in r.text
        assert not (
            await call_tool(url, "p", "read_file", {**at, "sha": first.data["sha"]})
        ).is_error
        repo.branches["main"]["f"] = data[::-1]
        r = await call_tool(url, "p", "read_file", {**at, "sha": first.data["sha"]})
        assert r.is_error and "has changed" in r.text


async def test_a_diff_part_of_a_branch_that_moved_is_refused() -> None:
    repo, contents = _big_branch(commits=3, files=1)
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        first = await ok(url, "diff_branch", base)
        assert first.data is not None
        head = first.data["head_sha"]
        assert head == f"{3:040x}"
        (f,) = first.data["files"]
        at = {**base, "path": f["path"], "diff_offset": f["diff_next_offset"]}
        r = await call_tool(url, "p", "diff_branch", at)
        assert r.is_error and "needs head_sha" in r.text
        assert not (await call_tool(url, "p", "diff_branch", {**at, "head_sha": head})).is_error
        # A new commit on the branch: the earlier part's offsets and
        # cursors no longer describe it.
        history = (repo.compare or {})["commits"]
        history.append(
            {"sha": f"{4:040x}", "commit": {"message": "more"}, "parents": [{"sha": head}]}
        )
        r = await call_tool(url, "p", "diff_branch", {**at, "head_sha": head})
        assert r.is_error and "has moved" in r.text


async def test_one_cursor_pages_only_its_own_list() -> None:
    repo, _ = _big_branch(commits=140, files=3)
    with world(repo) as (url, _):
        s = await sid(url)
        base = {"session_id": s, "repo": "acme/site", "branch": "work"}
        first = await ok(url, "diff_branch", base)
        assert first.data is not None
        commits, files = first.data["commits_next_cursor"], first.data["files_next_cursor"]
        assert commits and files
        only_files = await ok(url, "diff_branch", {**base, "files_cursor": files})
        assert only_files.data is not None
        # The first page of commits is not sent again.
        assert "commits" not in only_files.data and only_files.data["files"]
        only_commits = await ok(url, "diff_branch", {**base, "commits_cursor": commits})
        assert only_commits.data is not None
        assert "files" not in only_commits.data and only_commits.data["commits"]
        both = await ok(
            url, "diff_branch", {**base, "commits_cursor": commits, "files_cursor": files}
        )
        assert both.data is not None and both.data["commits"] and both.data["files"]
