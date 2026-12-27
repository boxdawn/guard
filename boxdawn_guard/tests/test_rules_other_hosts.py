"""The rule files (`tool_policy`) in the agents that are not Claude Code: a call to a connected server's tool,
as each agent's own hook gets it. The answers were written down before the code, as a table: seven rule
files by four calls by whether somebody is present."""
from __future__ import annotations

import functools
import json
import sys

import pytest

from boxdawn_guard import agy_hook, policy_files, policy_hook, tool_policy

NOTE = "ask the DBA first"
KNOWN = {"v": 1, "mcp": {"known": ["github"], "unlisted": "ask"}}
DENY = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny", "note": NOTE}]}}
ASK = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "ask"}]}}
ORG_UNLISTED = {"v": 1, "mcp": {"unlisted": "ask"}}
# name -> (the org's file, the person's); None: no file
FILES = {"F0": (None, None), "F1": (None, KNOWN), "F2": (None, DENY), "F3": (None, ASK), "F4": (None, "{not json"),
         "F5": (DENY, KNOWN), "F6": (ORG_UNLISTED, None)}
# file -> the answer for C1 (a tool of `prod-db`), C2 (of `github`), C3 (of `other`), C4 (which server cannot be told)
# where an ask reaches the person and somebody is present. `-`: no answer.
PRESENT = {"F0": "----", "F1": "a-aa", "F2": "d--d", "F3": "a--a", "F4": "aaaa", "F5": "d-ad", "F6": "aaaa"}
CALLS = ("C1", "C2", "C3", "C4")


def expected(file: str, call: str, asks: bool) -> str:
    """With nobody present, or in an agent an ask does not reach, a rule that asks refuses."""
    said = PRESENT[file][CALLS.index(call)]
    return "d" if said == "a" and not asks else said


def test_the_table_has_the_numbers_written_down_before_the_code():
    with_asks = [expected(f, c, True) for f in FILES for c in CALLS]
    assert (with_asks.count("-"), with_asks.count("a"), with_asks.count("d")) == (10, 14, 4)    # where an ask is put
    without = [expected(f, c, False) for f in FILES for c in CALLS]
    assert (without.count("-"), without.count("a"), without.count("d")) == (10, 0, 18)          # Antigravity: 28


@pytest.fixture
def rules(tmp_path, monkeypatch):
    """Puts a pair of rule files in place; every entry point then reads them from there."""
    home, org = tmp_path / "home", tmp_path / "org" / "policy.json"
    (home / ".boxdawn-guard").mkdir(parents=True)
    org.parent.mkdir()
    env = {"CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}
    whole = policy_hook.answer_mcp
    monkeypatch.setattr(policy_hook, "answer_mcp", functools.partial(whole, env=env, home=str(home), platform="linux"))
    monkeypatch.setattr(policy_hook, "answer_web",
                        functools.partial(policy_hook.answer_web, env=env, home=str(home), platform="linux"))

    def put(file):
        of_org, of_person = FILES[file] if isinstance(file, str) else file
        if of_org is not None:
            org.write_text(json.dumps(of_org), encoding="utf-8")
            env[policy_files.ORG_ENV] = str(org)
        if of_person is not None:
            text = of_person if isinstance(of_person, str) else json.dumps(of_person)
            (home / ".boxdawn-guard" / "policy.json").write_text(text, encoding="utf-8")
    return put


# ── Antigravity ──────────────────────────────────────────────────────────────

def agy(name="call_mcp_tool", **args):
    return {"hookEventName": "PreToolUse", "toolCall": {"id": "1", "name": name, "args": args}, "cwd": "/work/proj"}


AGY_CALLS = {"C1": agy(ServerName="prod-db", ToolName="query", Arguments={"sql": "select 1"}),
             "C2": agy(ServerName="github", ToolName="list", Arguments={}),
             "C3": agy(ServerName="other", ToolName="run", Arguments={}),
             "C4": agy(ServerName=["prod-db"], ToolName="query")}
AGY_SAYS = {"-": None, "a": "force_ask", "d": "deny"}


@pytest.mark.parametrize("file", list(FILES))
@pytest.mark.parametrize("call", CALLS)
@pytest.mark.parametrize("present", [True, False])
def test_antigravity_answers_as_the_table_says(rules, monkeypatch, file, call, present):
    rules(file)
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: not present)
    out = agy_hook.decide(AGY_CALLS[call])
    want = AGY_SAYS[expected(file, call, present)]   # with nobody there to approve, a rule that asks refuses
    assert (out or {}).get("decision") == want, out
    if out is not None:
        assert set(out) == {"decision", "reason"} and out["reason"].startswith("Boxdawn guard: ")
        assert NOTE not in out["reason"]                       # the model reads this text
        assert ("nobody is present" in out["reason"]) == (want == "deny" and expected(file, call, True) == "a")
        assert policy_hook.CANNOT_ASK not in out["reason"]


@pytest.mark.parametrize("args", [
    {}, {"ServerName": "prod-db"}, {"ToolName": "query"}, {"ServerName": "", "ToolName": "query"},
    {"ServerName": "  ", "ToolName": "query"}, {"ServerName": "prod-db", "ToolName": 3}, {"ServerName": None, "ToolName": None},
])
def test_antigravity_names_that_are_not_there_meet_the_strongest_thing_a_file_says(rules, monkeypatch, args):
    rules("F2")
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    assert agy_hook.decide(agy(**args))["decision"] == "deny"
    for not_an_object in (None, "prod-db", ["prod-db", "query"]):
        payload = agy()
        payload["toolCall"]["args"] = not_an_object
        assert agy_hook.decide(payload)["decision"] == "deny"


@pytest.mark.parametrize("server", ["Prod-DB", "PROD-DB", " prod-db", "prod-db ", "Prod-Db\t", "prod_db", "PROD_DB "])
def test_antigravity_a_name_the_model_wrote_another_way_meets_the_rule_and_is_not_the_known_server(rules, monkeypatch, server):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F2")
    assert agy_hook.decide(agy(ServerName=server, ToolName="Query"))["decision"] == "deny"
    assert agy_hook.decide(agy(ServerName="prod-dbx", ToolName="query")) is None


@pytest.mark.parametrize("server", ["GitHub", "GITHUB", " github", "github ", "git_hub", "git-hub"])
def test_antigravity_a_known_server_is_known_letter_for_letter(rules, monkeypatch, server):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F1")
    assert agy_hook.decide(agy(ServerName="github", ToolName="list")) is None
    assert agy_hook.decide(agy(ServerName=server, ToolName="list"))["decision"] == "force_ask"   # not among the known


def test_antigravity_a_tool_named_with_its_server_is_every_server_the_name_may_be(rules, monkeypatch):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F2")
    assert agy_hook.decide(agy("mcp_prod-db_query"))["decision"] == "deny"
    assert agy_hook.decide(agy("mcp_github_list")) is None
    assert agy_hook.decide(agy("mcp_x"))["decision"] == "deny"                      # no way to cut it
    assert agy_hook.decide(agy("mcp_" + "_".join("abcdefghijk")))["decision"] == "deny"   # more ways than are tried


def test_antigravity_a_known_server_with_an_underscore_in_a_name_is_asked_about(rules, monkeypatch):
    """`mcp_github_list_all` may be `list_all` of `github` or `all` of `github_list`: the second is not known."""
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F1")
    assert agy_hook.decide(agy("mcp_github_list")) is None
    assert agy_hook.decide(agy("mcp_github_list_all"))["decision"] == "force_ask"


def test_antigravity_who_is_present_is_looked_for_only_when_a_rule_asks(rules, monkeypatch):
    looked = []
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: looked.append(cwd) or False)
    rules("F2")
    assert agy_hook.decide(AGY_CALLS["C1"])["decision"] == "deny" and agy_hook.decide(AGY_CALLS["C2"]) is None
    assert looked == []
    rules("F1")
    assert agy_hook.decide(AGY_CALLS["C3"])["decision"] == "force_ask" and looked == ["/work/proj"]


TOOL_RULE = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "tool": "drop_*", "level": "deny"}]}}


@pytest.mark.parametrize("tool", ["drop_table", "Drop_Table", "drop-table", "DROP-TABLE ", " drop_all"])
def test_antigravity_a_tools_name_the_model_wrote_another_way_meets_the_tools_rule(rules, monkeypatch, tool):
    """agy passes the tool's name on to the server as the model wrote it (1.6.0)."""
    monkeypatch.setitem(FILES, "T", (None, TOOL_RULE))
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("T")
    assert agy_hook.decide(agy(ServerName="prod-db", ToolName=tool))["decision"] == "deny"
    assert agy_hook.decide(agy(ServerName="prod-db", ToolName="select")) is None


@pytest.mark.parametrize("name", ["list_resources", "read_resource"])
def test_antigravity_a_servers_resources_meet_the_rules_for_the_server(rules, monkeypatch, name):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    monkeypatch.setitem(FILES, "T", (None, TOOL_RULE))
    rules("F2")
    assert agy_hook.decide(agy(name, ServerName="prod-db", Uri="x://y"))["decision"] == "deny"
    assert agy_hook.decide(agy(name, ServerName="Prod_DB"))["decision"] == "deny"
    assert agy_hook.decide(agy(name, ServerName="github")) is None
    assert agy_hook.decide(agy(name))["decision"] == "deny" and agy_hook.decide(agy(name, ServerName=""))["decision"] == "deny"


@pytest.mark.parametrize("name", ["list_resources", "read_resource"])
def test_antigravity_a_servers_resources_meet_the_known_servers_and_no_tools_rule(rules, monkeypatch, name):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    monkeypatch.setitem(FILES, "T", (None, TOOL_RULE))
    rules("T")
    assert agy_hook.decide(agy(name, ServerName="prod-db")) is None        # the rule is for some of its tools
    rules("F1")
    assert agy_hook.decide(agy(name, ServerName="github")) is None
    assert agy_hook.decide(agy(name, ServerName="other"))["decision"] == "force_ask"


def test_antigravity_what_is_not_such_a_call_is_judged_as_before(rules, monkeypatch):
    rules("F4")
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    assert agy_hook.decide(agy("search_web", query="x")) is None and agy_hook.decide(agy("view_file", Path="a")) is None
    assert agy_hook.decide({**agy(), "hookEventName": "PostToolUse"}) is None


def test_with_no_rule_file_a_servers_tool_loads_no_judging_code():
    code = ("import sys, os, tempfile\n"
            "os.environ['HOME'] = os.environ['USERPROFILE'] = tempfile.mkdtemp()\n"
            "os.environ.pop('BOXDAWN_GUARD_ORG_POLICY', None)\n"
            "from boxdawn_guard import agy_hook, policy_hook\n"
            "policy_hook.os_home = lambda: None\n"
            "call = {'hookEventName': 'PreToolUse', 'toolCall': {'name': 'call_mcp_tool', 'args': "
            "{'ServerName': 'a', 'ToolName': 'b'}}}\n"
            "assert agy_hook.decide(call) is None\n"
            "print(sorted(m for m in sys.modules if m in ('boxdawn_guard.command_guard', 'boxdawn_guard.command_hook', "
            "'tree_sitter', 'boxdawn_guard.judgment_log')))\n")
    import subprocess
    done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "[]", done.stdout + done.stderr


# ── Gemini CLI ───────────────────────────────────────────────────────────────

def gemini(name, server=None, tool=None, **more):
    payload = {"hook_event_name": "BeforeTool", "tool_name": name, "tool_input": {"sql": "select 1"}, "cwd": "/work/proj",
               **more}
    if server is not None:
        payload["mcp_context"] = {"server_name": server, "tool_name": tool, "command": "npx", "args": ["x"]}
    return payload


GEMINI_CALLS = {"C1": gemini("mcp_prod-db_query", "prod-db", "query"), "C2": gemini("mcp_github_list", "github", "list"),
                "C3": gemini("mcp_other_run", "other", "run"), "C4": gemini("mcp_x")}


@pytest.mark.parametrize("file", list(FILES))
@pytest.mark.parametrize("call", CALLS)
def test_gemini_answers_as_the_table_says(rules, monkeypatch, file, call):
    from boxdawn_guard import gemini_hook
    rules(file)
    monkeypatch.setattr(gemini_hook, "_nobody_there", lambda argv: pytest.fail("who is there is not looked for"))
    out = gemini_hook.decide(GEMINI_CALLS[call])
    want = {"-": None, "d": "deny"}[expected(file, call, False)]
    assert (out or {}).get("decision") == want, out
    if out is not None:
        assert set(out) == {"decision", "reason"} and NOTE not in out["reason"]
        assert (policy_hook.CANNOT_ASK in out["reason"]) == (expected(file, call, True) == "a")


def test_gemini_what_it_says_of_the_call_is_the_call_whatever_the_name_is(rules):
    from boxdawn_guard import gemini_hook
    rules("F2")
    # the name Gemini CLI makes: other characters `_`, the middle cut out past 63 characters, no second `mcp_`
    for name in ("mcp_prod-db_query", "mcp_prod_db_run_a_query", "mcp_" + "a" * 26 + "..." + "b" * 30, "mcp_prod-db", "anything"):
        assert gemini_hook.decide(gemini(name, "prod-db", "query"))["decision"] == "deny", name
        assert gemini_hook.decide(gemini(name, "github", "query")) is None, name
    # a name that looks like the refused server's, of a server that is not it
    assert gemini_hook.decide(gemini("mcp_prod-db_query", "github", "prod-db_query")) is None


@pytest.mark.parametrize("context", [{}, {"server_name": "prod-db"}, {"tool_name": "query"}, {"server_name": 3, "tool_name": "q"},
                                     {"server_name": " ", "tool_name": "q"}, {"server_name": "prod-db", "tool_name": None}])
def test_gemini_a_context_that_does_not_name_the_call_meets_the_strongest_thing_a_file_says(rules, context):
    from boxdawn_guard import gemini_hook
    rules("F2")
    assert gemini_hook.decide({**gemini("mcp_github_list"), "mcp_context": context})["decision"] == "deny"


def test_gemini_without_the_context_the_name_is_every_server_it_may_be(rules):
    from boxdawn_guard import gemini_hook
    rules("F2")
    assert gemini_hook.decide(gemini("mcp_prod-db_query"))["decision"] == "deny"
    assert gemini_hook.decide(gemini("mcp_github_list")) is None
    assert gemini_hook.decide(gemini("mcp_" + "a" * 26 + "..." + "b" * 30))["decision"] == "deny"   # its middle cut out
    assert gemini_hook.decide(gemini("mcp_x"))["decision"] == "deny"
    for not_a_context in (None, "prod-db", ["github"]):
        assert gemini_hook.decide({**gemini("mcp_github_list"), "mcp_context": not_a_context}) is None
    rules("F1")   # known: github; `mcp_github_list_all` may be a tool of `github_list`
    assert gemini_hook.decide(gemini("mcp_github_list")) is None
    assert gemini_hook.decide(gemini("mcp_github_list_all"))["decision"] == "deny"
    assert gemini_hook.decide(gemini("mcp_github_list_all", "github", "list_all")) is None


def test_gemini_what_is_not_such_a_call_is_judged_as_before(rules):
    from boxdawn_guard import gemini_hook
    rules("F4")
    assert gemini_hook.decide(gemini("web_fetch")) is None and gemini_hook.decide(gemini("google_web_search")) is None
    assert gemini_hook.decide({**gemini("mcp_github_list", "github", "list"), "hook_event_name": "AfterTool"}) is None
    assert gemini_hook.decide({**gemini("mcp_github_list"), "tool_name": 3})["decision"] == "deny"   # as before


# ── the parts every agent's hook shares ──────────────────────────────────────

DOTTED = {"v": 1, "mcp": {"known": ["my.srv"], "unlisted": "deny",
                          "rules": [{"server": "their.srv", "level": "deny"}]}}


@pytest.mark.parametrize("server", ["my srv", "my_srv", "my:srv", "my/srv", "my@srv"])
def test_a_server_whose_name_is_given_is_a_known_server_by_that_name_alone(rules, monkeypatch, server):
    """In Claude Code a server is told from its tools' names, where `my.srv` and `my_srv` are written the
    same. These two agents give the name itself, and there the two are two servers."""
    from boxdawn_guard import gemini_hook
    monkeypatch.setitem(FILES, "DOTTED", (None, DOTTED))
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("DOTTED")
    assert gemini_hook.decide(gemini("mcp_my_srv_query", "my.srv", "query")) is None
    assert agy_hook.decide(agy(ServerName="my.srv", ToolName="query")) is None
    assert gemini_hook.decide(gemini("mcp_my_srv_query", server, "query"))["decision"] == "deny"
    assert agy_hook.decide(agy(ServerName=server, ToolName="query"))["decision"] == "deny"
    assert agy_hook.decide(agy("read_resource", ServerName=server, Uri="x://y"))["decision"] == "deny"
    # a rule is met either way, as before: the stronger
    assert gemini_hook.decide(gemini("mcp_x", server.replace("my", "their"), "query"))["decision"] == "deny"


def test_a_server_cut_from_a_tools_name_is_a_known_server_as_before(rules, monkeypatch):
    """Claude Code's way, and the way of a name these agents give no server beside: unchanged."""
    policy = tool_policy.parse(json.dumps(DOTTED))
    met = tool_policy.met_mcp
    for server in ("my.srv", "my_srv", "my srv"):
        assert met(policy, server, "query") is None, server
    assert met(policy, "my.srv", "query", given=True) is None
    assert met(policy, "my_srv", "query", given=True).rule == "policy.mcp_unlisted"
    assert tool_policy.met_mcp_name(policy, "mcp__my_srv__query") is None


def test_where_an_ask_does_not_reach_the_person_a_rule_that_asks_refuses_and_says_so():
    ask = tool_policy.Met("ask", "policy.mcp_unlisted")
    decision, reason, _, findings, escalated = policy_hook.ruling([("org", ask)], unattended=False, asks=False)
    assert (decision, escalated) == ("deny", True) and policy_hook.CANNOT_ASK in reason
    assert findings == (("policy.mcp_unlisted", "ask"),)
    assert "닿는지 알 수 없어" in policy_hook.ruling([("person", ask)], unattended=False, asks=False, korean=True)[1]
    deny = tool_policy.Met("deny", "policy.mcp")
    assert policy_hook.CANNOT_ASK not in policy_hook.ruling([("person", deny)], unattended=False, asks=False)[1]
    assert policy_hook.ruling([("person", ask)], unattended=False)[0] == "ask"      # Claude Code: as it was


def test_the_cuts_of_a_name_with_one_underscore():
    assert tool_policy.mcp_cuts("mcp_a_b") == [("a", "b")]
    assert tool_policy.mcp_cuts("mcp_a_b_c") == [("a", "b_c"), ("a_b", "c")]
    for name in ("mcp_", "mcp_a", "mcp_a_", "mcp__a", "mcp_" + "_".join("abcdefghij"), "mcp_a_" + "b" * 300, "a_b", 3, None):
        assert tool_policy.mcp_cuts(name) is None or name == "mcp__a", name
    assert tool_policy.mcp_cuts("mcp__a") is None


# ── OpenCode ─────────────────────────────────────────────────────────────────
# What the plugin sends (`plugin-opencode/index.js`): in 2 the server as OpenCode has it and the tool's two
# names; `None` for a call whose server cannot be told. No ask reaches the person: the table's `a` is `d`.

def opencode(**what):
    return {"host": "opencode", "api": 2, "kind": "rules", **what}


OPENCODE_CALLS = {"C1": opencode(mcp={"server": "prod-db", "tools": ["query"]}),
                  "C2": opencode(mcp={"server": "github", "tools": ["list"]}),
                  "C3": opencode(mcp={"server": "other", "tools": ["run"]}),
                  "C4": opencode(mcp=None)}
WEB = {"v": 1, "web": {"known": ["good.example"], "unlisted": "ask", "rules": [{"host": "evil.example", "level": "deny"}]}}


@pytest.mark.parametrize("file", list(FILES))
@pytest.mark.parametrize("call", CALLS)
def test_opencode_answers_as_the_table_says(rules, file, call):
    from boxdawn_guard import opencode_hook
    rules(file)
    out = opencode_hook.decide(OPENCODE_CALLS[call])
    want = expected(file, call, False)
    assert (out is None) == (want == "-"), out
    if out is not None:
        assert out["decision"] == "deny" and set(out) == {"decision", "reason"} and NOTE not in out["reason"]
        assert (policy_hook.CANNOT_ASK in out["reason"]) == (expected(file, call, True) == "a")


@pytest.mark.parametrize("mcp", [
    None, {}, "prod-db", ["prod-db", "query"], {"server": "prod-db"}, {"server": "prod-db", "tools": []},
    {"server": "prod-db", "tools": "query"}, {"server": "prod-db", "tools": ["query", 3]}, {"server": "", "tools": ["q"]},
    {"server": " ", "tools": ["q"]}, {"server": ["prod-db"], "tools": ["q"]}, {"server": "prod-db", "tools": [""]},
])
def test_opencode_a_call_whose_server_cannot_be_told_meets_the_strongest_thing_a_file_says(rules, mcp):
    from boxdawn_guard import opencode_hook
    rules("F2")
    assert opencode_hook.decide(opencode(mcp=mcp))["decision"] == "deny"


def test_opencode_a_call_whose_server_cannot_be_told_meets_no_rule_about_fetching(rules):
    from boxdawn_guard import opencode_hook
    rules((None, WEB))
    assert opencode_hook.decide(opencode(mcp=None)) is None


def test_opencode_the_name_it_has_a_server_under_is_not_the_known_server_written_another_way(rules):
    from boxdawn_guard import opencode_hook
    rules((None, {"v": 1, "mcp": {"known": ["my.srv", "git_hub"], "unlisted": "ask",
                                  "rules": [{"server": "a.b", "tool": "drop_table_x", "level": "deny"}]}}))
    assert opencode_hook.decide(opencode(mcp={"server": "git_hub", "tools": ["query"]})) is None
    assert opencode_hook.decide(opencode(mcp={"server": "my_srv", "tools": ["query"]}))["decision"] == "deny"   # unlisted
    assert opencode_hook.decide(opencode(mcp={"server": "git-hub", "tools": ["query"]}))["decision"] == "deny"
    # a rule is met by either writing of the server, and by either name of the tool
    said = opencode_hook.decide(opencode(mcp={"server": "a_b", "tools": ["drop.table x", "drop_table_x"]}))
    assert said["decision"] == "deny" and policy_hook.CANNOT_ASK not in said["reason"]


@pytest.mark.parametrize("api", [1, 2])
@pytest.mark.parametrize("url,want", [
    ("https://evil.example/x", "d"), ("https://a.evil.example/", "d"), ("https://good.example/page", "-"),
    ("https://other.example/", "d"),                       # unlisted asks: no ask reaches the person
    ("ftp://good.example/", "d"), (None, "d"), (3, "d"), ("", "d"), ("https://good.example\\@evil.example/", "d"),
])
def test_opencode_a_fetch_meets_the_rules_about_hosts(rules, api, url, want):
    from boxdawn_guard import opencode_hook
    rules((None, WEB))
    out = opencode_hook.decide({**opencode(web=url), "api": api})
    assert (out is None) == (want == "-"), out
    if out is not None:
        assert out["decision"] == "deny"


def test_opencode_a_fetch_meets_no_rule_about_servers_and_a_broken_file_refuses_both(rules):
    from boxdawn_guard import opencode_hook
    rules("F2")
    assert opencode_hook.decide(opencode(web="https://evil.example/")) is None
    rules("F4")
    assert opencode_hook.decide(opencode(web="https://evil.example/"))["decision"] == "deny"
    assert opencode_hook.decide(opencode(mcp={"server": "github", "tools": ["list"]}))["decision"] == "deny"


@pytest.mark.parametrize("payload", [
    opencode(), {**opencode(mcp=None), "api": 3}, {**opencode(mcp=None), "host": "x"}, {**opencode(mcp=None), "kind": "rule"},
])
def test_opencode_an_input_that_is_not_one_of_these_is_refused(rules, payload):
    from boxdawn_guard import opencode_hook
    assert opencode_hook.decide(payload)["decision"] == "deny"


def test_opencode_is_told_where_the_rule_files_are(tmp_path, monkeypatch):
    from boxdawn_guard import opencode_hook
    home, other = str(tmp_path / "home"), str(tmp_path / "other")
    monkeypatch.setattr(policy_hook, "_homes", lambda h, o: (home, other))
    monkeypatch.delenv(policy_files.ORG_ENV, raising=False)
    said = opencode_hook.decide({"host": "opencode", "api": 2, "kind": "rule-places"})
    want = [p for p, _, _ in policy_files.places({}, home, platform=sys.platform, other_home=other) if p]
    assert said == {"places": want, "always": False} and len(want) >= 2
    assert all(p.endswith("policy.json") for p in want) and sum(p.startswith(str(tmp_path)) for p in want) == 2
    monkeypatch.setenv(policy_files.ORG_ENV, str(tmp_path / "named.json"))
    said = opencode_hook.decide({"host": "opencode", "api": 1, "kind": "rule-places"})
    assert said["always"] is True and str(tmp_path / "named.json") in said["places"]


def test_opencode_the_rules_load_no_judging_code():
    code = ("import sys, os, tempfile, json\n"
            "home = tempfile.mkdtemp()\n"
            "os.environ['HOME'] = os.environ['USERPROFILE'] = home\n"
            "os.environ.pop('BOXDAWN_GUARD_ORG_POLICY', None)\n"
            "os.mkdir(os.path.join(home, '.boxdawn-guard'))\n"
            "open(os.path.join(home, '.boxdawn-guard', 'policy.json'), 'w').write(json.dumps("
            "{'v': 1, 'mcp': {'rules': [{'server': 'a', 'level': 'deny'}]}, 'web': {'unlisted': 'deny'}}))\n"
            "from boxdawn_guard import opencode_hook, policy_hook\n"
            "policy_hook.os_home = lambda: None\n"
            "ask = lambda **what: opencode_hook.decide({'host': 'opencode', 'api': 2, 'kind': 'rules', **what})\n"
            "assert ask(mcp={'server': 'a', 'tools': ['b']})['decision'] == 'deny'\n"
            "assert ask(web='https://x.example/')['decision'] == 'deny'\n"
            "assert opencode_hook.decide({'host': 'opencode', 'api': 2, 'kind': 'rule-places'})['places']\n"
            "print(sorted(m for m in sys.modules if m in ('boxdawn_guard.command_guard', 'boxdawn_guard.command_hook', "
            "'tree_sitter', 'boxdawn_guard.judgment_log')))\n")
    import subprocess
    done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "[]", done.stdout + done.stderr


def test_folding_is_for_rules_alone_and_changes_nothing_where_it_is_not_asked_for():
    policy = tool_policy.parse(json.dumps({"v": 1, "mcp": {"known": ["GitHub"], "unlisted": "ask",
                                                           "rules": [{"server": "Prod-*", "tool": "Drop*", "level": "deny"}]}}))
    met = tool_policy.met_mcp
    assert met(policy, "prod-db", "drop_all") .level == "ask" and met(policy, "prod-db", "drop_all", fold=True).level == "deny"
    assert met(policy, "Prod-db", "Drop") .level == "deny"
    assert met(policy, "GitHub", "x") is None and met(policy, "GitHub", "x", fold=True) is None
    assert met(policy, "github", "x", fold=True).rule == "policy.mcp_unlisted"
