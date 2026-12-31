"""The rule files asked before a connected server's tool or a fetch, in Claude Code (`bdxguard policy-hook`),
and `bdxguard policy [on|off]`, which puts the hook's line into a person's own settings and takes it out."""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys

import pytest

from boxdawn_guard import call_log, judgment_log, policy_files, policy_hook, tool_policy

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NOTE = "ask the DBA first"


@pytest.fixture
def place(tmp_path):
    home, org = tmp_path / "home", tmp_path / "org" / "policy.json"
    (home / ".boxdawn-guard").mkdir(parents=True)
    org.parent.mkdir()
    return home, org


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")


def person_file(home):
    return home / ".boxdawn-guard" / "policy.json"


def env_for(org=None, **extra):
    env = {"CLAUDE_PLUGIN_OPTION_LANGUAGE": "English", **extra}
    if org is not None:
        env[policy_files.ORG_ENV] = str(org)
    return env


def mcp(name="mcp__prod-db__query", server=None, mode="default", **extra):
    payload = {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": {"sql": "select 1"},
               "permission_mode": mode, **extra}
    if server:
        payload["mcp_server"] = {"name": server, "source": "user"}
    return payload


def fetch(url="https://pastebin.com/raw/x", mode="default"):
    return {"hook_event_name": "PreToolUse", "tool_name": "WebFetch", "tool_input": {"url": url, "prompt": "x"},
            "permission_mode": mode}


def ask(place, payload, env=None):
    home, _ = place
    out = policy_hook.answer(payload, env=env_for() if env is None else env, home=str(home), platform="linux",
                             record=False)
    if out is None:
        return None, "", None
    hook = out["hookSpecificOutput"]
    assert hook["hookEventName"] == "PreToolUse" and set(out) <= {"hookSpecificOutput", "systemMessage"}
    return hook["permissionDecision"], hook["permissionDecisionReason"], out.get("systemMessage")


ORG = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "tool": "*", "level": "deny", "note": NOTE}]},
       "web": {"rules": [{"host": "pastebin.com", "level": "deny"}]}}
PERSON_KNOWN = {"v": 1, "mcp": {"known": ["prod-db", "github"], "unlisted": "ask"},
                "web": {"known": ["pastebin.com"], "unlisted": "ask"}}


def test_no_rule_file_is_no_answer(place):
    assert ask(place, mcp()) == (None, "", None) and ask(place, fetch()) == (None, "", None)


def test_a_file_that_says_nothing_about_the_call_is_no_answer(place):
    home, _ = place
    put(person_file(home), {"v": 1})
    assert ask(place, mcp())[0] is None and ask(place, fetch())[0] is None
    put(person_file(home), {"v": 1, "mcp": {"rules": [{"server": "other", "level": "deny"}]}})
    assert ask(place, mcp())[0] is None


def test_what_one_file_calls_known_does_not_excuse_a_call_from_the_other(place):
    home, org = place
    put(org, ORG)
    put(person_file(home), PERSON_KNOWN)
    decision, reason, for_person = ask(place, mcp(), env_for(org))
    assert decision == "deny" and "the organization's rule file" in reason
    assert NOTE not in reason and NOTE in for_person  # the writer's note goes to the person only
    assert ask(place, fetch(), env_for(org))[0] == "deny"
    assert ask(place, mcp("mcp__github__list"), env_for(org))[0] is None


def test_a_persons_own_file_asks(place):
    home, _ = place
    put(person_file(home), PERSON_KNOWN)
    decision, reason, for_person = ask(place, mcp("mcp__unknown__x"))
    assert decision == "ask" and "not among the known servers in your rule file" in reason and for_person is None
    decision, reason, _ = ask(place, fetch("https://example.org/"))
    assert decision == "ask" and "not among the known hosts in your rule file" in reason
    assert ask(place, fetch("https://www.pastebin.com/x"))[0] is None


@pytest.mark.parametrize("text", ["{not json", '{"v": 2}', '{"v": 1, "mcp": {"allow": ["x"]}}', "[]", ""])
def test_a_persons_file_that_cannot_be_used_asks_about_every_call(place, text):
    home, _ = place
    put(person_file(home), text)
    for payload in (mcp(), mcp("mcp__github__list"), fetch(), fetch("https://example.org/")):
        decision, reason, for_person = ask(place, payload)
        assert decision == "ask" and "your rule file cannot be used" in reason
        assert for_person and "your rule file:" in for_person  # what is wrong, for the person


def test_an_orgs_file_that_is_named_and_not_there_asks(place):
    home, org = place
    decision, reason, for_person = ask(place, mcp(), env_for(org))
    assert decision == "ask" and "the organization's rule file cannot be used" in reason
    assert "not there" in for_person
    put(org, "{broken")
    assert ask(place, fetch(), env_for(org))[0] == "ask"


def test_with_nobody_present_an_ask_is_a_deny(place):
    home, org = place
    put(person_file(home), PERSON_KNOWN)
    decision, reason, _ = ask(place, mcp("mcp__unknown__x", mode="bypassPermissions"))
    assert decision == "deny" and policy_hook.NOBODY in reason
    put(org, {"v": 1, "mcp": {"unlisted": "ask"}})
    assert ask(place, mcp("mcp__unknown__x", mode="bypassPermissions"), env_for(org))[0] == "deny"


def test_with_never_ask_on_a_persons_ask_is_refused_and_an_orgs_ask_is_asked(place):
    home, org = place
    never = {"CLAUDE_PLUGIN_OPTION_NEVER_ASK": "true"}
    put(person_file(home), PERSON_KNOWN)
    decision, reason, _ = ask(place, mcp("mcp__unknown__x"), env_for(**never))
    assert decision == "deny" and policy_hook.TOLD in reason and "command" not in policy_hook.TOLD
    put(person_file(home), "{broken")
    assert ask(place, fetch(), env_for(**never))[0] == "deny"
    person_file(home).unlink()
    put(org, {"v": 1, "mcp": {"unlisted": "ask"}, "web": {"unlisted": "ask"}})
    decision, reason, _ = ask(place, mcp("mcp__unknown__x"), env_for(org, **never))
    assert decision == "ask" and policy_hook.TOLD not in reason  # an org's own rule that asks keeps asking
    put(person_file(home), PERSON_KNOWN)  # both ask: the org's question is still asked
    assert ask(place, mcp("mcp__unknown__x"), env_for(org, **never))[0] == "ask"
    put(org, "{broken")
    assert ask(place, fetch("https://example.org/"), env_for(org, **never))[0] == "ask"


def test_the_servers_own_name_is_used_only_when_the_tools_name_starts_with_it(place):
    home, _ = place
    put(person_file(home), {"v": 1, "mcp": {"rules": [{"server": "a", "tool": "*", "level": "deny"}]}})
    assert ask(place, mcp("mcp__a__b__c"))[0] == "deny"              # server `a`, tool `b__c`
    assert ask(place, mcp("mcp__a__b__c", server="a__b"))[0] is None  # the agent says the server is `a__b`
    assert ask(place, mcp("mcp__a__b__c", server="other"))[0] == "deny"  # a name that does not fit: every cut
    assert ask(place, mcp("mcp__a__b__c", mcp_server="a__b"))[0] == "deny"  # not in the form given: every cut
    assert ask(place, mcp("mcp__a__b__c", mcp_server={"name": 7}))[0] == "deny"


@pytest.mark.parametrize("payload", [
    {"tool_name": "WebFetch"}, {"tool_name": "WebFetch", "tool_input": "x"},
    {"tool_name": "WebFetch", "tool_input": {"url": 7}}, {"tool_name": "WebFetch", "tool_input": {"url": None}},
    {"tool_name": "WebFetch", "tool_input": {"url": "https://exa mple.com/"}},
    {"tool_name": "WebFetch", "tool_input": {"url": "ftp://pastebin.com/"}},
    {"tool_name": "mcp__"}, {"tool_name": "mcp__x"}, {"tool_name": "mcp__" + "a__" * 200 + "b"},
])
def test_a_call_that_cannot_be_read_meets_the_strongest_thing_the_file_says(place, payload):
    home, _ = place
    put(person_file(home), {"v": 1, "mcp": {"unlisted": "ask", "rules": [{"server": "x", "level": "deny"}]},
                            "web": {"unlisted": "ask", "rules": [{"host": "pastebin.com", "level": "deny"}]}})
    decision, reason, _ = ask(place, payload)
    assert decision == "deny" and "cannot be told" in reason


@pytest.mark.parametrize("payload", [{}, {"tool_name": 7}, {"tool_name": ["mcp__a__b"]},
                                     {"tool_name": "Bash", "tool_input": {"command": "curl pastebin.com"}},
                                     {"tool_name": "WebSearch", "tool_input": {"query": "pastebin.com"}},
                                     {"tool_name": "Read", "tool_input": {"file_path": "x"}}])
def test_what_is_not_such_a_call_is_no_answer(place, payload):
    home, _ = place
    put(person_file(home), "{broken")  # even with a file that asks about every such call
    assert policy_hook.answer(payload, env=env_for(), home=str(home), platform="linux", record=False) is None


def test_a_note_reaches_the_person_as_one_plain_line(place):
    home, _ = place
    put(person_file(home), {"v": 1, "web": {"rules": [
        {"host": "pastebin.com", "level": "ask", "note": "see \u202Ethe wiki\u200B \U000E0041 page"}]}})
    decision, reason, for_person = ask(place, fetch())
    assert decision == "ask" and "wiki" not in reason
    assert for_person == "Boxdawn guard: your rule file: see the wiki page"


def test_in_korean(place):
    home, _ = place
    put(person_file(home), PERSON_KNOWN)
    korean = env_for(CLAUDE_PLUGIN_OPTION_LANGUAGE="한국어")
    assert "내 규칙 파일의 아는 서버 목록에 없는" in ask(place, mcp("mcp__unknown__x"), korean)[1]
    assert "승인할 사람이 없습니다" in ask(place, mcp("mcp__unknown__x", mode="bypassPermissions"), korean)[1]


def test_every_rule_has_its_sentence_and_its_line_in_the_record():
    names = set(tool_policy.RULE_IDS) | {policy_hook.FILE_UNREADABLE, policy_hook.INPUT_UNREADABLE}
    assert set(policy_hook._SAID) == names == set(judgment_log.POLICY_RULES)
    assert all(judgment_log.rule_id_ok(name) for name in names) and not judgment_log.rule_id_ok("policy.other")
    assert not names & set(judgment_log.RULES)


def test_a_decision_is_in_the_judgment_record_by_rule_name_only(place, tmp_path):
    home, _ = place
    data = tmp_path / "data"
    put(person_file(home), {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny", "note": NOTE}]},
                            "web": {"unlisted": "ask"}})
    env = env_for(CLAUDE_PLUGIN_DATA=str(data))
    policy_hook.answer(mcp(), env=env, home=str(home), platform="linux")
    policy_hook.answer(fetch(mode="bypassPermissions"), env=env, home=str(home), platform="linux")
    policy_hook.answer(mcp("mcp__github__x"), env=env, home=str(home), platform="linux")  # no decision: no line
    lines = judgment_log.read(str(data))
    assert [(line["tool"], line["decision"], line["escalated"], line["findings"]) for line in lines] == [
        ("mcp", "deny", False, [{"rule": "policy.mcp", "level": "deny", "target": None}]),
        ("web", "deny", True, [{"rule": "policy.web_unlisted", "level": "ask", "target": None}])]
    text = "".join(p.read_text("ascii") for p in (data / judgment_log.LOG_DIR).iterdir())
    assert "prod-db" not in text and "pastebin" not in text and NOTE not in text


def test_the_two_readings_of_a_host_are_one():
    for url in ("https://example.com./", "https://EXAMPLE.com:8443/x", "http://u:p@example.com/", "ftp://example.com/",
                "https://ex\u00ADample.com/", "https://example\u3002com/", "https://ex%61mple.com/", "example.com", 7):
        assert tool_policy.host_of(url) == call_log.web_host(url)


def run(args, raw, home, extra=None):
    code = ("import sys, json\nfrom boxdawn_guard import policy_hook\n"
            "code = policy_hook.main() if sys.argv[1:] == ['policy-hook'] else policy_hook.cli(sys.argv[1:], exe='X')\n"
            "sys.stderr.write('\\n' + json.dumps([code, sorted(m for m in sys.modules "
            "if m.startswith('boxdawn_guard'))]))\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "BOXDAWN"))}
    env.update({"HOME": str(home), "USERPROFILE": str(home), "CLAUDE_PLUGIN_OPTION_LANGUAGE": "English",
                **(extra or {})})
    done = subprocess.run([sys.executable, "-c", code, *args], input=raw, capture_output=True, cwd=ROOT, env=env,
                          timeout=120)
    exit_code, modules = json.loads(done.stderr.decode().splitlines()[-1])
    return exit_code, done.stdout, set(modules)


HEAVY = {"boxdawn_guard.command_guard", "boxdawn_guard.command_hook", "boxdawn_guard.judgment_log",
         "boxdawn_guard.messages_ko", "boxdawn_guard.never_ask", "boxdawn_guard.powershell_guard"}


def test_the_hook_with_no_decision_prints_nothing_and_loads_no_judging_code(place):
    home, _ = place
    for raw in (json.dumps(mcp()).encode(), json.dumps(fetch()).encode(), b"not json", b"", b"[]"):
        code, out, modules = run(["policy-hook"], raw, home)
        assert (code, out) == (0, b"") and not HEAVY & modules
    put(person_file(home), PERSON_KNOWN)
    code, out, modules = run(["policy-hook"], json.dumps(mcp("mcp__github__x")).encode(), home)
    assert (code, out) == (0, b"") and not HEAVY & modules


def test_the_hook_prints_one_json_object_for_a_decision(place, tmp_path):
    home, _ = place
    put(person_file(home), PERSON_KNOWN)
    code, out, _ = run(["policy-hook"], json.dumps(mcp("mcp__unknown__x")).encode(), home,
                       {"CLAUDE_PLUGIN_DATA": str(tmp_path / "data")})
    said = json.loads(out)
    assert code == 0 and said["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert len(judgment_log.read(str(tmp_path / "data"))) == 1


def test_the_exe_knows_the_two_commands():
    with open(os.path.join(ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        text = f.read()
    assert '["policy-hook"]' in text and '["policy"]' in text
    with open(os.path.join(ROOT, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        assert "policy-hook" not in f.read()  # the plugin has no such line: whoever uses rules has it


# ── `bdxguard policy [on|off]` ─────────────────────────────────────────────────

def cli(place, *args, exe="C:/data/current/bdxguard.exe"):
    home, _ = place
    out = io.StringIO()
    code = policy_hook.cli(["policy", *args], env={}, home=str(home), platform="linux", exe=exe, out=out)
    return code, out.getvalue()


def settings(home):
    return home / ".claude" / "settings.json"


OTHERS = {"model": "x", "permissions": {"allow": ["Bash(ls *)"]}, "hooks": {
    "Stop": [{"hooks": [{"type": "command", "command": "notify"}]}],
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/bin/other", "args": ["x"]}]},
                   {"matcher": "mcp__.*", "hooks": [{"type": "command", "command": "their-own-mcp-check"}]}]}}


def test_on_adds_one_line_and_makes_an_empty_rule_file(place):
    home, _ = place
    person_file(home).parent.rmdir()
    code, said = cli(place, "on")
    assert code == 0 and "was added" in said and "An empty rule file was made" in said
    value = json.loads(settings(home).read_text("utf-8"))
    assert value == {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [
        {"type": "command", "command": "C:/data/current/bdxguard.exe", "args": ["policy-hook"], "timeout": 10}]}]}}
    assert "onFailure" not in settings(home).read_text("utf-8")  # with the plugin removed it must not block
    assert json.loads(person_file(home).read_text("utf-8")) == {"v": 1}
    assert policy_files.read(str(person_file(home)), "person").state == policy_files.READ


def test_on_twice_is_one_line_and_keeps_the_rule_file(place):
    home, _ = place
    put(person_file(home), PERSON_KNOWN)
    assert cli(place, "on")[0] == 0
    before = settings(home).read_bytes()
    code, said = cli(place, "on")
    assert code == 0 and "is already in" in said and settings(home).read_bytes() == before
    assert json.loads(person_file(home).read_text("utf-8")) == PERSON_KNOWN
    groups = json.loads(before)["hooks"]["PreToolUse"]
    assert len(groups) == 1 and len(groups[0]["hooks"]) == 1


def test_on_and_off_leave_everything_else_as_it_was(place):
    home, _ = place
    put(settings(home), OTHERS)
    assert cli(place, "on")[0] == 0
    value = json.loads(settings(home).read_text("utf-8"))
    assert value["hooks"]["PreToolUse"][:2] == OTHERS["hooks"]["PreToolUse"] and len(value["hooks"]["PreToolUse"]) == 3
    assert {k: v for k, v in value.items() if k != "hooks"} == {k: v for k, v in OTHERS.items() if k != "hooks"}
    code, said = cli(place, "off")
    assert code == 0 and "taken out" in said and "The rule file stays" in said
    assert json.loads(settings(home).read_text("utf-8")) == OTHERS
    assert cli(place, "off")[0] == 0 and json.loads(settings(home).read_text("utf-8")) == OTHERS


def test_off_takes_only_this_guards_hook_out_of_a_group_it_shares(place):
    home, _ = place
    ours = {"type": "command", "command": "D:\\x\\current\\bdxguard.exe", "args": ["policy-hook"]}
    theirs = {"type": "command", "command": "their-check"}
    not_ours = [{"type": "command", "command": "bdxguard.exe", "args": []},            # the plugin's own judging line
                {"type": "command", "command": "other.exe", "args": ["policy-hook"]}]  # another program
    put(settings(home), {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [theirs, ours, *not_ours]}]}})
    assert cli(place, "off")[0] == 0
    assert json.loads(settings(home).read_text("utf-8")) == {"hooks": {"PreToolUse": [
        {"matcher": "mcp__.*|WebFetch", "hooks": [theirs, *not_ours]}]}}


def test_off_with_nothing_else_leaves_no_empty_hooks(place):
    home, _ = place
    cli(place, "on")
    cli(place, "off")
    assert json.loads(settings(home).read_text("utf-8")) == {}


@pytest.mark.parametrize("text", ["{not json", "[1]", '"x"', '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}',
                                  '{"hooks": {"PreToolUse": ["x"]}}', '{"hooks": {"PreToolUse": [{"hooks": 1}]}}'])
@pytest.mark.parametrize("what", ["on", "off"])
def test_a_settings_file_that_is_not_what_claude_code_reads_is_not_changed(place, text, what):
    home, _ = place
    put(settings(home), text)
    person_file(home).parent.rmdir()
    code, said = cli(place, what)
    assert code == 1 and "was not changed" in said and settings(home).read_text("utf-8") == text
    assert not person_file(home).exists() and [p.name for p in settings(home).parent.iterdir()] == ["settings.json"]


def test_status_says_what_is_on_and_which_files_were_read(place):
    home, _ = place
    code, said = cli(place)
    assert code == 0 and ": off in " in said and "your file" in said and "no file" in said
    cli(place, "on")
    put(person_file(home), "{broken")
    code, said = cli(place)
    assert ": the hook line is there in " in said and "cannot be used" in said
    assert not settings(home).with_name("settings.json.tmp").exists()


def test_the_claude_config_folder_is_followed_and_other_words_are_refused(place, tmp_path):
    home, _ = place
    out = io.StringIO()
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path / "cfg")}
    assert policy_hook.cli(["policy", "on"], env=env, home=str(home), platform="linux", exe="X", out=out) == 0
    assert (tmp_path / "cfg" / "settings.json").exists() and not settings(home).exists()
    assert policy_hook.cli(["policy", "reset"], env=env, home=str(home), exe="X", out=out) == 2
    assert policy_hook.cli(["policy", "on"], env=env, home=str(home), platform="linux", exe=None, out=out) == 1


# ── after review ───────────────────────────────────────────────────────────────

DEEP = b'{"hook_event_name": "PreToolUse", "tool_name": "mcp__prod-db__query", "permission_mode": "default", ' \
       b'"tool_input": ' + b"[" * 5000 + b"]" * 5000 + b"}"


def read(raw):
    return policy_hook.read_input(io.BytesIO(raw))


UNREADABLE = [DEEP, DEEP.replace(b"[" * 5000 + b"]" * 5000, b"9" * 5000), b"not json", b"", b"[]", b'"x"', b"null",
              "{}".encode("utf-16")]
ASKS = {"v": 1, "mcp": {"unlisted": "ask"}, "web": {"rules": [{"host": "pastebin.com", "level": "ask"}]}}
DENIES = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny"}]}}


@pytest.mark.parametrize("raw", UNREADABLE)
def test_an_input_this_guard_cannot_read_meets_the_strongest_thing_a_file_says(place, raw):
    home, org = place
    assert ask(place, read(raw)) == (None, "", None)  # no rule file: nothing
    put(person_file(home), {"v": 1})
    assert ask(place, read(raw)) == (None, "", None)  # a file with no rule: nothing
    put(person_file(home), DENIES)                    # a deny for some server: it may be this call
    decision, reason, _ = ask(place, read(raw))
    assert decision == "deny" and "cannot read what this call is" in reason and "your rule file" in reason
    put(person_file(home), "{broken")                 # a file that cannot be used asks, as for any call
    assert ask(place, read(raw))[0] in ("ask", "deny") and "cannot be used" in ask(place, read(raw))[1]


def test_what_makes_an_input_unreadable_does_not_turn_a_deny_into_an_ask(place):
    home, _ = place
    put(person_file(home), DENIES)
    assert ask(place, mcp())[0] == "deny"
    for raw in UNREADABLE[:2]:  # the same call, with arguments this guard cannot read
        assert b'"mcp__prod-db__query"' in raw and ask(place, read(raw))[0] == "deny"


def test_an_unreadable_input_is_asked_about_only_where_the_files_ask_and_somebody_is_surely_present(place):
    home, org = place
    put(person_file(home), ASKS)
    assert ask(place, read(DEEP))[0] == "ask"  # one mode, as plain text, with somebody present
    assert ask(place, read(DEEP), env_for(CLAUDE_PLUGIN_OPTION_NEVER_ASK="true"))[0] == "deny"
    put(org, ASKS)
    assert ask(place, read(DEEP), env_for(org, CLAUDE_PLUGIN_OPTION_NEVER_ASK="true"))[0] == "ask"  # the org's
    person_file(home).unlink()
    org.unlink()
    put(person_file(home), ASKS)
    for raw in (DEEP.replace(b'"permission_mode": "default", ', b""),                       # no mode
                DEEP.replace(b'"default"', b'"\\u0064efault"'),                             # written another way
                DEEP.replace(b'"permission_mode"', b'"permission_\\u006dode"'),
                DEEP.replace(b'"tool_input": ', b'"tool_input": {"permission_mode": "default"}, "x": '),  # twice
                DEEP.replace(b'"default"', b'"somethingNew"'), DEEP.decode().encode("utf-16"), b"not json", b""):
        decision, reason, _ = ask(place, read(raw))
        assert decision == "deny" and policy_hook.NOBODY in reason, raw[:120]


@pytest.mark.parametrize("mode", sorted(policy_hook.UNATTENDED_MODES))
def test_an_unreadable_input_with_nobody_present_is_denied(place, mode):
    home, _ = place
    put(person_file(home), ASKS)
    raw = DEEP.replace(b'"default"', b'"' + mode.encode() + b'"')
    decision, reason, _ = ask(place, read(raw))
    assert decision == "deny" and policy_hook.NOBODY in reason
    assert not policy_hook.PRESENT_MODES & policy_hook.UNATTENDED_MODES


def test_the_hook_answers_a_deeply_nested_input(place, tmp_path):
    home, _ = place
    put(person_file(home), ASKS)
    code, out, _ = run(["policy-hook"], DEEP, home, {"CLAUDE_PLUGIN_DATA": str(tmp_path / "data")})
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    put(person_file(home), DENIES)
    code, out, _ = run(["policy-hook"], DEEP, home, {"CLAUDE_PLUGIN_DATA": str(tmp_path / "data")})
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    # Both lines, in whatever order: `read` orders them by the wall clock's second, and the two hooks are two
    # processes, so a clock set back between them (seen under WSL) puts the second line first.
    assert sorted((line["decision"], line["findings"][0]["rule"]) for line in judgment_log.read(str(tmp_path / "data"))) == [
        ("ask", "policy.input_unreadable"), ("deny", "policy.input_unreadable")]


def test_the_modes_with_nobody_present_are_the_command_hooks_own():
    from boxdawn_guard.command_rules_source import default_command_rules
    assert policy_hook.UNATTENDED_MODES is default_command_rules().unattended_modes
    assert {"bypassPermissions", "dontAsk"} <= policy_hook.UNATTENDED_MODES


def test_dont_ask_is_a_deny(place):
    home, _ = place
    put(person_file(home), PERSON_KNOWN)
    assert ask(place, mcp("mcp__unknown__x", mode="dontAsk"))[0] == "deny"
    assert ask(place, fetch("https://example.org/", mode="dontAsk"))[0] == "deny"
    assert ask(place, mcp("mcp__unknown__x", mode="acceptEdits"))[0] == "ask"


def test_a_server_named_by_its_own_name_is_met_by_what_the_agent_gives(place):
    home, _ = place
    put(person_file(home), {"v": 1, "mcp": {"known": ["claude.ai Gmail"], "unlisted": "deny",
                                            "rules": [{"server": "bad.server", "level": "deny"}]}})
    assert ask(place, mcp("mcp__bad_server__run", server="bad.server"))[0] == "deny"
    assert ask(place, mcp("mcp__bad_server__run"))[0] == "deny"
    assert ask(place, mcp("mcp__claude_ai_Gmail__send_message", server="claude.ai Gmail"))[0] is None
    assert ask(place, mcp("mcp__claude_ai_Gmail__send_message"))[0] is None


def test_the_persons_file_is_read_from_the_systems_home_too(place, tmp_path):
    home, _ = place
    real = tmp_path / "real"
    put(person_file(real), {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny"}]}})

    def asked(payload, **more):
        out = policy_hook.answer(payload, env=env_for(), home=str(home), platform="linux", record=False, **more)
        return out and out["hookSpecificOutput"]["permissionDecision"]

    assert asked(mcp()) is None                                   # the home the hook has: no file
    assert asked(mcp(), other_home=str(real)) == "deny"           # the person's own home: its rule
    put(person_file(home), PERSON_KNOWN)                          # both: each by itself, the strongest
    assert asked(mcp(), other_home=str(real)) == "deny"
    assert asked(mcp("mcp__unknown__x"), other_home=str(real)) == "ask"
    assert asked(mcp(), other_home=str(home)) is None             # the same folder is read once
    out = io.StringIO()
    policy_hook.cli(["policy"], env={}, home=str(home), platform="linux", out=out, other_home=str(real))
    assert str(person_file(real)) in out.getvalue() and str(person_file(home)) in out.getvalue()
    # Why there is a second file of the person's is said on its line, and on no other.
    first, second = [x for x in out.getvalue().splitlines() if x.startswith("  your file ")]
    assert str(person_file(home)) in first and "account's own home" not in first
    assert str(person_file(real)) in second and "your account's own home folder" in second and "asks the file in each" in second
    out = io.StringIO()
    policy_hook.cli(["policy"], env={}, home=str(home), platform="linux", out=out, other_home=str(home))
    assert "account's own home" not in out.getvalue() and out.getvalue().count("  your file ") == 1


def test_on_says_beforehand_what_the_change_notice_will_say_of_this_line(place):
    home, _ = place
    code, said = cli(place, "on")
    assert code == 0 and "With `change_notice` on" in said and "hooks are new in your settings: that is this line" in said
    code, said = cli(place, "on")                      # nothing was written: nothing will be said of it
    assert code == 0 and "is already in" in said and "change_notice" not in said
    code, said = cli(place, "on", exe="D:/other/current/bdxguard.exe")   # written again: the notice says "changed"
    assert code == 0 and "was written again" in said and "hooks changed in your settings: that is this line" in said
    code, said = cli(place, "off")
    assert code == 0 and "change_notice" not in said


def test_status_says_what_the_line_does_not_do(place):
    home, _ = place
    cli(place, "on")
    said = cli(place)[1]
    assert "takes longer than 10 seconds, the call goes on" in said and "`never_ask`" in said


def test_a_settings_file_that_cannot_be_written_is_said_and_nothing_is_left(place, monkeypatch):
    home, _ = place
    put(settings(home), OTHERS)
    before = settings(home).read_bytes()

    def refuse(*_):
        raise PermissionError("read only")
    monkeypatch.setattr(policy_hook.os, "replace", refuse)
    for what in ("on", "off"):
        if what == "off":
            put(settings(home), {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [
                {"type": "command", "command": "bdxguard.exe", "args": ["policy-hook"]}]}]}})
            before = settings(home).read_bytes()
        code, said = cli(place, what)
        assert code == 1 and "was not changed: it could not be written (PermissionError)" in said
        assert settings(home).read_bytes() == before
        assert [p.name for p in settings(home).parent.iterdir()] == ["settings.json"]


@pytest.mark.skipif(os.name == "nt", reason="who may read a file is not a mode there")
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o444, 0o644])
def test_a_settings_file_keeps_who_may_read_it(place, mode):
    home, _ = place
    put(settings(home), OTHERS)
    os.chmod(settings(home), mode)
    for what in ("on", "off"):
        assert cli(place, what)[0] == 0
        assert stat.S_IMODE(os.stat(settings(home)).st_mode) == mode
    assert [p.name for p in settings(home).parent.iterdir()] == ["settings.json"]


def test_a_settings_file_that_was_not_there_is_made_as_any_file_is(place):
    home, _ = place
    assert cli(place, "on")[0] == 0 and json.loads(settings(home).read_text("utf-8"))["hooks"]
    if os.name != "nt":
        made = home / "made-here"
        made.write_text("x")
        assert stat.S_IMODE(os.stat(settings(home)).st_mode) == stat.S_IMODE(os.stat(made).st_mode)


def test_a_settings_file_that_is_a_link_stays_a_link_and_the_file_it_names_is_changed(place, tmp_path):
    home, _ = place
    kept = tmp_path / "dotfiles" / "claude-settings.json"
    put(kept, OTHERS)
    settings(home).parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(kept, settings(home))
    except OSError:
        pytest.skip("no links may be made here")
    code, said = cli(place, "on")
    assert code == 0 and f"{settings(home)} is a link: the file it names was changed ({os.path.realpath(kept)})" in said
    assert os.path.islink(settings(home)) and policy_hook.is_on(json.loads(kept.read_text("utf-8")))
    assert [p.name for p in kept.parent.iterdir()] == [kept.name]
    assert [p.name for p in settings(home).parent.iterdir()] == ["settings.json"]
    code, said = cli(place, "off")
    assert code == 0 and "is a link" in said and os.path.islink(settings(home))
    assert json.loads(kept.read_text("utf-8")) == OTHERS


def test_a_settings_file_that_is_no_link_is_not_said_to_be_one(place):
    home, _ = place
    put(settings(home), OTHERS)
    assert "is a link" not in cli(place, "on")[1] + cli(place, "off")[1]


@pytest.mark.parametrize("text,what", [
    ('{"model": "a", "model": "b"}', "a key is in it twice (`model`)"),
    ('{"hooks": {"Stop": [], "Stop": [{"hooks": []}]}}', "a key is in it twice (`Stop`)"),
    ('{"x": [{"a": 1, "a": 1}]}', "a key is in it twice (`a`)"),
    ('{"limit": 1e999}', "it holds a number too large to be written again"),
    ('{"x": [-1e999]}', "it holds a number too large to be written again"),
])
def test_a_settings_file_that_would_not_come_back_as_it_was_is_not_changed(place, text, what):
    home, _ = place
    put(settings(home), text)
    for turn in ("on", "off"):
        code, said = cli(place, turn)
        assert code == 1 and f"was not changed: {what}" in said and settings(home).read_text("utf-8") == text
    assert [p.name for p in settings(home).parent.iterdir()] == ["settings.json"]
    assert "cannot be told" in cli(place)[1]


def test_a_settings_file_nested_too_deep_is_not_changed(place):
    home, _ = place
    text = '{"x": ' + "[" * 5000 + "]" * 5000 + "}"
    put(settings(home), text)
    for what in ("on", "off"):
        code, said = cli(place, what)
        assert code == 1 and "nested too deep" in said and settings(home).read_text("utf-8") == text
    assert "cannot be told" in cli(place)[1]


def test_the_mark_and_the_line_ends_of_the_settings_file_are_kept(place):
    home, _ = place
    settings(home).parent.mkdir(parents=True, exist_ok=True)
    settings(home).write_bytes(b"\xef\xbb\xbf" + json.dumps(OTHERS, indent=2).replace("\n", "\r\n").encode() + b"\r\n")
    before = settings(home).read_bytes()
    code, said = cli(place, "on")
    assert code == 0 and "indentation" in said.splitlines()[0]  # said before it is written again
    raw = settings(home).read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")
    assert cli(place, "off")[0] == 0 and settings(home).read_bytes() == before


def test_a_line_written_by_hand_as_one_shell_line_is_this_guards_too(place):
    home, _ = place
    by_hand = {"type": "command", "command": '"C:/Users/me/.claude/plugins/data/x/current/bdxguard.exe" policy-hook'}
    put(settings(home), {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [by_hand]}]}})
    assert "the hook line is there, not as `policy on` writes it (it is written as one shell line" in cli(place)[1]
    code, said = cli(place, "on")
    assert code == 0 and "it is written as one shell line" in said and "was written again" in said
    assert json.loads(settings(home).read_text("utf-8")) == STANDARD
    assert cli(place, "off")[0] == 0 and json.loads(settings(home).read_text("utf-8")) == {}
    put(settings(home), {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [by_hand]}]}})
    assert cli(place, "off")[0] == 0 and json.loads(settings(home).read_text("utf-8")) == {}
    for other in ("bdxguard.exe policy-hook --x", "echo bdxguard policy-hook done", "other.exe policy-hook"):
        assert not policy_hook._ours({"type": "command", "command": other})


def test_hooks_turned_off_are_said(place):
    home, _ = place
    put(settings(home), {"disableAllHooks": True})
    code, said = cli(place, "on")
    assert code == 0 and "was added" in said and "hooks are turned off there" in said
    assert "hooks are turned off there" in cli(place)[1]


STANDARD = {"hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [
    {"type": "command", "command": "C:/data/current/bdxguard.exe", "args": ["policy-hook"], "timeout": 10}]}]}}


@pytest.mark.parametrize("matcher,hook,what", [
    ("WebFetch", {"args": ["policy-hook"], "timeout": 10}, "its matcher is `WebFetch`, not `mcp__.*|WebFetch`"),
    ("mcp__good__.*", {"args": ["policy-hook"], "timeout": 10}, "its matcher is `mcp__good__.*`"),
    ("mcp__.*|WebFetch", {"args": ["policy-hook"], "timeout": 10, "command": "C:/old/bdxguard.exe"},
     "it names another place for the program"),
    ("mcp__.*|WebFetch", {"args": ["policy-hook"]}, "its time limit is not 10 seconds"),
    ("mcp__.*|WebFetch", {"args": ["policy-hook"], "timeout": 600}, "its time limit is not 10 seconds"),
])
def test_on_writes_a_line_that_differs_as_it_should_be_and_says_what_differed(place, matcher, hook, what):
    home, _ = place
    theirs = {"type": "command", "command": "their-check"}
    line = {"type": "command", "command": "C:/data/current/bdxguard.exe", **hook}
    put(settings(home), {"model": "x", "hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [theirs, line]}]}})
    assert "the hook line is there, not as `policy on` writes it" in cli(place)[1] and what in cli(place)[1]
    code, said = cli(place, "on")
    assert code == 0 and what in said and "was written again" in said and "is already in" not in said
    assert json.loads(settings(home).read_text("utf-8")) == {"model": "x", "hooks": {"PreToolUse": [
        {"matcher": matcher, "hooks": [theirs]}, STANDARD["hooks"]["PreToolUse"][0]]}}
    before = settings(home).read_bytes()
    code, said = cli(place, "on")
    assert code == 0 and "is already in" in said and settings(home).read_bytes() == before
    assert ": the hook line is there in " in cli(place)[1]


def test_a_line_that_is_there_twice_becomes_one(place):
    home, _ = place
    group = STANDARD["hooks"]["PreToolUse"][0]
    put(settings(home), {"hooks": {"PreToolUse": [group, group]}})
    code, said = cli(place, "on")
    assert code == 0 and "it is there more than once" in said
    assert json.loads(settings(home).read_text("utf-8")) == STANDARD


def test_the_view_does_not_fault_the_programs_place_where_it_cannot_know_it(place):
    home, _ = place
    put(settings(home), STANDARD)
    out = io.StringIO()
    assert policy_hook.cli(["policy"], env={}, home=str(home), platform="linux", exe=None, out=out) == 0
    assert ": the hook line is there in " in out.getvalue()


def nested(depth):
    return b'{"hook_event_name": "PreToolUse", "tool_name": "mcp__prod-db__query", "permission_mode": "default", ' \
           b'"tool_input": ' + b"[" * depth + b"]" * depth + b"}"


def test_how_deep_an_input_may_be_is_counted_here_and_is_the_same_on_every_system(place):
    home, _ = place
    put(person_file(home), {"v": 1, "mcp": {"unlisted": "ask", "rules": [{"server": "other", "level": "deny"}]}})
    readable = read(nested(policy_hook.DEEPEST - 1))   # the input's own object is one level
    assert isinstance(readable, dict) and ask(place, readable)[0] == "ask"         # the rule for this server
    for depth in (policy_hook.DEEPEST, 200, 900, 5000):
        raw = nested(depth)
        assert isinstance(read(raw), policy_hook.Unreadable), depth
        assert ask(place, read(raw))[0] == "deny", depth                              # the strongest thing said
    assert not policy_hook.too_deep({"a": [{"b": 1}] * 1000}) and policy_hook.too_deep([[[]]] * 3) is False


def test_the_answer_for_what_the_files_said_knows_nothing_of_the_agent():
    """`ruling`: what `judge` answers once it has read the call, given only what each file said."""
    ask_, deny = tool_policy.Met("ask", "policy.mcp_unlisted"), tool_policy.Met("deny", "policy.mcp", NOTE)
    assert policy_hook.ruling([], unattended=False) is None and policy_hook.ruling([], unattended=True) is None
    assert policy_hook.ruling([("person", ask_)], unattended=False)[0] == "ask"
    assert policy_hook.ruling([("person", ask_)], unattended=True)[::4] == ("deny", True)
    assert policy_hook.ruling([("person", ask_)], unattended=False, never_ask=True)[::4] == ("deny", True)
    assert policy_hook.ruling([("org", ask_)], unattended=False, never_ask=True)[::4] == ("ask", False)
    decision, reason, for_person, findings, escalated = policy_hook.ruling([("person", ask_), ("org", deny)], unattended=False)
    assert (decision, escalated) == ("deny", False) and NOTE in for_person and NOTE not in reason
    assert findings == (("policy.mcp_unlisted", "ask"), ("policy.mcp", "deny"))


def test_the_data_folder_is_the_one_the_program_was_put_in(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "data" / "current" / "bdxguard.exe"))
    assert policy_hook._data_dir({"CLAUDE_PLUGIN_DATA": "/named"}) == str(tmp_path / "data") == policy_hook._data_dir({})
    monkeypatch.setattr(sys, "executable", str(tmp_path / "dist" / "bdxguard.exe"))
    assert policy_hook._data_dir({"CLAUDE_PLUGIN_DATA": "/named"}) == "/named"
    assert policy_hook._data_dir({}) == str(tmp_path)
