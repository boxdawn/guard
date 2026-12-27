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
    with_asks = [expected(f, c, asks) for f in FILES for c in CALLS for asks in (True, False)]
    assert (with_asks.count("-"), with_asks.count("a"), with_asks.count("d")) == (20, 14, 22)   # Antigravity: 56
    without = [expected(f, c, False) for f in FILES for c in CALLS]
    assert (without.count("-"), without.count("a"), without.count("d")) == (10, 0, 18)          # per mode, no ask


@pytest.fixture
def rules(tmp_path, monkeypatch):
    """Puts a pair of rule files in place; every entry point then reads them from there."""
    home, org = tmp_path / "home", tmp_path / "org" / "policy.json"
    (home / ".boxdawn-guard").mkdir(parents=True)
    org.parent.mkdir()
    env = {"CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}
    whole = policy_hook.answer_mcp
    monkeypatch.setattr(policy_hook, "answer_mcp", functools.partial(whole, env=env, home=str(home), platform="linux"))

    def put(file: str):
        of_org, of_person = FILES[file]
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
    want = AGY_SAYS[expected(file, call, present)]
    assert (out or {}).get("decision") == want, out
    if out is not None:
        assert set(out) == {"decision", "reason"} and out["reason"].startswith("Boxdawn guard: ")
        assert NOTE not in out["reason"]                       # the model reads this text
        assert ("nobody is present" in out["reason"]) == (want == "deny" and expected(file, call, True) == "a")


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


@pytest.mark.parametrize("server", ["Prod-DB", "PROD-DB", " prod-db", "prod-db ", "Prod-Db\t"])
def test_antigravity_a_name_the_model_wrote_another_way_meets_the_rule_and_is_not_the_known_server(rules, monkeypatch, server):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F2")
    assert agy_hook.decide(agy(ServerName=server, ToolName="Query"))["decision"] == "deny"
    assert agy_hook.decide(agy(ServerName="prod-dbx", ToolName="query")) is None


@pytest.mark.parametrize("server", ["GitHub", "GITHUB", " github", "github "])
def test_antigravity_a_known_server_is_known_letter_for_letter(rules, monkeypatch, server):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    rules("F1")
    assert agy_hook.decide(agy(ServerName="github", ToolName="list")) is None
    assert agy_hook.decide(agy(ServerName=server, ToolName="list"))["decision"] == "force_ask"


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


# ── the parts every agent's hook shares ──────────────────────────────────────

def test_where_an_ask_does_not_reach_the_person_a_rule_that_asks_refuses_and_says_so():
    ask = tool_policy.Met("ask", "policy.mcp_unlisted")
    decision, reason, _, findings, escalated = policy_hook.decided([("org", ask)], unattended=False, asks=False)
    assert (decision, escalated) == ("deny", True) and policy_hook.CANNOT_ASK in reason
    assert findings == (("policy.mcp_unlisted", "ask"),)
    assert "물을 수 없어" in policy_hook.decided([("person", ask)], unattended=False, asks=False, korean=True)[1]
    deny = tool_policy.Met("deny", "policy.mcp")
    assert policy_hook.CANNOT_ASK not in policy_hook.decided([("person", deny)], unattended=False, asks=False)[1]
    assert policy_hook.decided([("person", ask)], unattended=False)[0] == "ask"      # Claude Code: as it was


def test_the_cuts_of_a_name_with_one_underscore():
    assert tool_policy.mcp_cuts("mcp_a_b") == [("a", "b")]
    assert tool_policy.mcp_cuts("mcp_a_b_c") == [("a", "b_c"), ("a_b", "c")]
    for name in ("mcp_", "mcp_a", "mcp_a_", "mcp__a", "mcp_" + "_".join("abcdefghij"), "mcp_a_" + "b" * 300, "a_b", 3, None):
        assert tool_policy.mcp_cuts(name) is None or name == "mcp__a", name
    assert tool_policy.mcp_cuts("mcp__a") is None


def test_folding_is_for_rules_alone_and_changes_nothing_where_it_is_not_asked_for():
    policy = tool_policy.parse(json.dumps({"v": 1, "mcp": {"known": ["GitHub"], "unlisted": "ask",
                                                           "rules": [{"server": "Prod-*", "tool": "Drop*", "level": "deny"}]}}))
    met = tool_policy.met_mcp
    assert met(policy, "prod-db", "drop_all") .level == "ask" and met(policy, "prod-db", "drop_all", fold=True).level == "deny"
    assert met(policy, "Prod-db", "Drop") .level == "deny"
    assert met(policy, "GitHub", "x") is None and met(policy, "GitHub", "x", fold=True) is None
    assert met(policy, "github", "x", fold=True).rule == "policy.mcp_unlisted"
