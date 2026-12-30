"""The OpenCode plugin (`plugin-opencode/index.js`) and the person's and the org's rule files: its hooks run
in node with a stand-in for OpenCode (`opencode_plugin_driver.mjs`) and this guard's own code as the guard
program. The hook inputs are as OpenCode 2.6.7, 2.4.5 and 1.19.6 were seen to send them (12-27). The
answers were written down before the code. Not on Windows: the plugin starts a program file there, and
this guard's code is none before it is built (the built packages are tried in `packaging/opencode_runtime_test.py`)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_HERE = os.path.dirname(os.path.abspath(__file__))
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(os.name == "nt" or not NODE, reason="needs node, and a guard program that is a script")

DENY = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny"},
                                  {"server": "my_srv", "tool": "drop_table_x", "level": "deny"}]}}
ASK = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "ask"}]}}
UNLISTED = {"v": 1, "mcp": {"known": ["git_hub"], "unlisted": "ask"}}
WEB = {"v": 1, "web": {"known": ["good.example"], "unlisted": "ask", "rules": [{"host": "evil.example", "level": "deny"}]}}

# The stand-in guard program: a line per call in the log (but for the snapshot a session's start asks for in the
# background, which is no call of a hook), then this guard's own OpenCode hook, which
# reads the rule files of the test's home and of nowhere else.
_GUARD = """#!/bin/sh
[ "$1" = opencode-start ] && exit 0
echo call >> "$BDX_TEST_LOG"
case "$BDX_TEST_MODE" in
  die) exit 3 ;;
  garbage) echo "not json" ; exit 0 ;;
  ask) echo '{"decision": "ask", "reason": "r"}' ; exit 0 ;;
  allow) echo '{"decision": "allow"}' ; exit 0 ;;
  bare) echo '{"places": "x", "always": false}' ; exit 0 ;;
esac
exec "%s" -B -c "
import os, sys
from boxdawn_guard import opencode_hook, policy_files, policy_hook
policy_hook.os_home = lambda: None
policy_files.org_paths = lambda env, platform: [(env['BOXDAWN_GUARD_ORG_POLICY'], True)] if env.get('BOXDAWN_GUARD_ORG_POLICY') else []
sys.exit(opencode_hook.main())
" opencode-hook
"""


def mcp(server, name, codemode=True, tool=None):
    return {"tool": tool or f"{server}_{name}", "info": {"name": name, "options": {"namespace": server, "codemode": codemode},
                                                         "id": f"{server}_{name}"},
            "codemode": codemode, "sessionID": "s", "agent": "build", "messageID": "m", "id": "c", "input": {"sql": "select 1"}}


def own(server, name, codemode=None):
    """One of OpenCode's own tools of Code Mode."""
    call = mcp(server, name)
    call["info"]["options"]["codemode"] = {"idempotent": True} if codemode is None else codemode
    return call


def flat(tool="prod-db_query"):
    """A server's tool called by its flat name with Code Mode on: OpenCode runs it itself, with no `info`."""
    return {"tool": tool, "codemode": True, "sessionID": "s", "agent": "build", "messageID": "m", "id": "c", "input": {}}


def webfetch(url="https://evil.example/x"):
    return {"tool": "webfetch", "info": {"name": "webfetch"}, "codemode": False, "sessionID": "s", "agent": "build",
            "messageID": "m", "id": "c", "input": {"url": url, "format": "text"}}


def fetch(url="https://evil.example/x", effect="allow", action="webfetch"):
    return {"sessionID": "s", "agent": "build", "action": action, "resources": [url], "metadata": {"method": "GET", "url": url},
            "source": {"type": "tool", "messageID": "m", "id": "c"}, "effect": effect}


EXECUTE = {"tool": "execute", "info": {"name": "execute", "freeform": {"type": "text", "field": "code"}}, "codemode": False,
           "sessionID": "s", "agent": "build", "messageID": "m", "id": "c", "input": {"code": "return 1"}}


@pytest.fixture
def plugin(tmp_path):
    """Runs steps through the plugin; gives each step's result. `rules`: the person's rule file to start with."""
    arch = subprocess.run([NODE, "-p", "process.platform + '-' + process.arch"], capture_output=True, text=True).stdout.strip()
    modules = tmp_path / "pkg" / "node_modules" / "@boxdawn"
    (modules / "oc").mkdir(parents=True)
    for file in ("index.js", "calls.js"):
        shutil.copy(os.path.join(_ROOT, "plugin-opencode", file), modules / "oc" / file)
    (modules / "oc" / "package.json").write_text('{"name": "@boxdawn/oc", "type": "module"}')
    (modules / f"oc-{arch}" / "bin").mkdir(parents=True)
    (modules / f"oc-{arch}" / "package.json").write_text('{"name": "@boxdawn/oc-%s"}' % arch)
    guard = modules / f"oc-{arch}" / "bin" / "bdxguard"
    guard.write_text(_GUARD % sys.executable)
    guard.chmod(0o755)
    home = tmp_path / "home"
    (home / ".boxdawn-guard").mkdir(parents=True)
    place = home / ".boxdawn-guard" / "policy.json"
    log = tmp_path / "calls.log"

    def run(steps, rules=None, env=None):
        if rules is not None:
            place.write_text(rules if isinstance(rules, str) else json.dumps(rules), encoding="utf-8")
        (tmp_path / "steps.json").write_text(json.dumps(steps), encoding="utf-8")
        environ = {k: v for k, v in os.environ.items() if k not in ("BOXDAWN_GUARD_ORG_POLICY", "BDX_TEST_MODE")}
        environ.update(HOME=str(home), PYTHONPATH=_ROOT, BDX_TEST_LOG=str(log), CLAUDE_PLUGIN_OPTION_LANGUAGE="English",
                       **(env or {}))
        done = subprocess.run([NODE, os.path.join(_HERE, "opencode_plugin_driver.mjs"), str(modules / "oc" / "index.js"),
                               str(tmp_path / "steps.json"), str(log)], capture_output=True, text=True, env=environ,
                              cwd=str(tmp_path), timeout=300)
        assert done.returncode == 0, done.stderr
        out = json.loads(done.stdout)
        for said in out:
            said["calls"] = len(said["calls"])
        return out
    run.place = str(place)
    return run


def refused(said) -> bool:
    return said.get("threw", "").startswith("Boxdawn guard: ")


def test_with_no_rule_file_the_guard_program_is_asked_once_where_they_are_and_never_again(plugin):
    out = plugin([{"tool": mcp("prod-db", "query")}, {"tool": mcp("git_hub", "query", codemode=False)}, {"tool": flat()},
                  {"tool": webfetch()}, {"permission": fetch()}, {"v1": {"input": {"tool": "webfetch"},
                                                                         "output": {"args": {"url": "https://evil.example/"}}}}])
    assert [s.get("threw") for s in out] == [None] * 6
    assert [s["calls"] for s in out] == [1] * 6 and out[4]["effect"] == "allow"


def test_what_is_no_servers_tool_and_no_fetch_asks_nothing(plugin):
    out = plugin([{"tool": EXECUTE}, {"tool": own("opencode", "models")}, {"tool": own("automation", "list")},
                  {"tool": {"tool": "read", "info": {"name": "read"}, "codemode": False, "input": {}}},
                  {"permission": fetch(action="prod-db_query")},
                  {"v1": {"input": {"tool": "prod-db_query"}, "output": {"args": {}}}},
                  {"v1": {"input": {"tool": "read"}, "output": {"args": {}}}}], rules=DENY)
    assert [s.get("threw") for s in out] == [None] * 7 and out[-1]["calls"] == 0


def test_2_a_servers_tool_meets_the_rules(plugin):
    out = plugin([{"tool": mcp("prod-db", "query")}, {"tool": mcp("prod-db", "query", codemode=False)},
                  {"tool": mcp("git_hub", "query")}, {"tool": mcp("my_srv", "drop.table x")},
                  {"tool": mcp("my_srv", "other")}], rules=DENY)
    assert [refused(s) for s in out] == [True, True, False, True, False]
    assert "rule file" in out[0]["threw"] and "a question is not known" not in out[0]["threw"]
    assert [s["calls"] for s in out] == [2, 3, 4, 5, 6]      # where they are, once; then each call


def test_2_a_rule_that_asks_refuses_and_says_why(plugin):
    out = plugin([{"tool": mcp("prod-db", "query")}], rules=ASK)
    assert refused(out[0]) and "a question is not known to reach you" in out[0]["threw"]


def test_2_a_rule_file_made_while_opencode_runs_is_met(plugin):
    out = plugin([{"tool": mcp("prod-db", "query")}, {"put": plugin.place, "text": json.dumps(DENY)},
                  {"tool": mcp("prod-db", "query")}])
    assert [refused(s) for s in out] == [False, False, True]


def test_2_a_call_with_no_info_is_some_servers_tool(plugin):
    # A flat name while Code Mode is on: `codemode` true in 2.6.7, false in 2.4.5.
    steps = [{"tool": flat()}, {"tool": {**flat(), "codemode": False}}, {"tool": flat("opencode_read_mcp_resource")},
             {"tool": flat("no_such")}, {"tool": {**flat(), "info": None}}]
    assert [refused(s) for s in plugin(steps, rules=DENY)] == [True] * 5
    assert [refused(s) for s in plugin(steps, rules=UNLISTED)] == [True] * 5
    assert [refused(s) for s in plugin(steps, rules=WEB)] == [False] * 5   # no rule about servers


def test_2_opencodes_own_tools_are_not_a_servers_and_a_server_of_that_name_is(plugin):
    # OpenCode's own come with `options.codemode` an object or `true` (`automation`'s `create`): the name tells.
    out = plugin([{"tool": own("opencode", "read_mcp_resource")}, {"tool": own("automation", "create", codemode=True)},
                  {"tool": own("automation", "list")}, {"tool": own("opencode", "worktree_remove", codemode={"pinned": True})},
                  {"tool": own("opencode.session", "rename", codemode=True)},
                  {"tool": own("opencode.session", "create", codemode={"pinned": True})},
                  {"tool": mcp("git_hub", "query")},
                  {"tool": own("opencode", "query")},                       # not one of OpenCode's own names
                  {"tool": own("automation", "run")}, {"tool": own("opencode", "create")}, {"tool": own("opencode", "session")},
                  {"tool": own("browser", "open")}, {"tool": own("constructor", "includes")},
                  {"tool": own("opencode_session", "rename")}, {"tool": own("opencodes.session", "rename")},
                  {"tool": own("opencode", ["models"])}, {"tool": own("opencode", None)}], rules=UNLISTED)
    assert [refused(s) for s in out] == [False] * 7 + [True] * 10
    assert out[5]["calls"] == 0


def test_2_the_webfetch_tool_and_code_modes_fetch_meet_the_rules_about_hosts(plugin):
    out = plugin([{"tool": webfetch()}, {"tool": webfetch("https://good.example/")}, {"tool": webfetch(None)},
                  {"permission": fetch()}, {"permission": fetch("https://good.example/")},
                  {"permission": fetch("https://other.example/")}, {"permission": fetch(effect="ask")},
                  {"permission": {**fetch(), "resources": []}}, {"permission": fetch(effect="deny")}], rules=WEB)
    assert [refused(s) for s in out[:3]] == [True, False, True]
    assert [s["effect"] for s in out[3:]] == ["deny", "allow", "deny", "deny", "deny", "deny"]
    assert out[3]["message"].startswith("Boxdawn guard: ") and out[4].get("message") is None
    assert out[8]["calls"] == out[7]["calls"] and out[8].get("message") is None      # denied already: not asked


def test_1_webfetch_meets_the_rules_about_hosts_and_a_servers_tool_is_not_judged(plugin):
    def call(tool, **args):
        return {"v1": {"input": {"tool": tool, "sessionID": "s", "callID": "c"}, "output": {"args": args}}}
    out = plugin([call("webfetch", url="https://evil.example/"), call("webfetch", url="https://good.example/"),
                  call("webfetch"), call("prod-db_query", sql="x")], rules={**WEB, "mcp": DENY["mcp"]})
    assert [refused(s) for s in out] == [True, False, True, False]
    assert out[3]["calls"] == out[2]["calls"]


@pytest.mark.parametrize("mode", ["die", "garbage", "ask", "allow"])
def test_a_guard_program_that_gives_no_answer_to_go_by_refuses(plugin, mode):
    out = plugin([{"tool": mcp("prod-db", "query")}, {"mode": mode}, {"tool": mcp("git_hub", "query")},
                  {"tool": webfetch("https://good.example/")}, {"permission": fetch("https://good.example/")},
                  {"v1": {"input": {"tool": "webfetch"}, "output": {"args": {"url": "https://good.example/"}}}},
                  {"mode": ""}, {"tool": mcp("git_hub", "query")}], rules=DENY)
    assert [refused(s) for s in out] == [True, False, True, True, False, True, False, False]
    assert out[4]["effect"] == "deny" and "refusing" in out[4]["message"]


@pytest.mark.parametrize("mode", ["die", "garbage", "ask", "bare"])
def test_a_guard_program_that_does_not_say_where_the_rule_files_are_refuses_until_it_does(plugin, mode):
    out = plugin([{"mode": mode}, {"tool": mcp("git_hub", "query")}, {"tool": webfetch()}, {"permission": fetch()},
                  {"tool": EXECUTE}, {"mode": ""}, {"tool": mcp("git_hub", "query")}, {"tool": mcp("git_hub", "query")}])
    assert [refused(s) for s in out] == [False, True, True, False, False, False, False, False]
    assert out[3]["effect"] == "deny" and out[7]["calls"] == out[6]["calls"]


def test_a_rule_file_the_org_names_is_asked_about_though_it_is_not_there(plugin, tmp_path):
    out = plugin([{"tool": mcp("git_hub", "query")}, {"tool": webfetch("https://good.example/")}],
                 env={"BOXDAWN_GUARD_ORG_POLICY": str(tmp_path / "gone.json")})
    assert [refused(s) for s in out] == [True, True] and out[1]["calls"] == 3


def own_api(call, body=None, effect="allow"):
    """A script's call of OpenCode's own API, as OpenCode 2.7.0 asks for it (`core/src/codemode/fetch.ts`)."""
    method, path = call.split(" ")
    return {"permission": {"sessionID": "s", "agent": "build", "action": "opencode_api", "resources": [call],
                           "metadata": {"input": {"method": method, "url": "opencode://" + path, **({"body": body} if body else {})}},
                           "source": {"type": "tool", "messageID": "m", "id": "c"}, "effect": effect}}


ASKS = ("PATCH /api/project/p1", "POST /api/session/ses_1/command", "DELETE /api/worktree")


def test_2_a_scripts_call_of_opencodes_own_api_that_can_run_or_remove_something_is_asked_about(plugin):
    body = '{"commands":{"start":"npm i"}}'
    out = plugin([own_api(c, body) for c in ASKS] + [{"approves": True}] + [own_api(c, body) for c in ASKS] + [own_api(ASKS[0])])
    for said, call in zip(out[:3], ASKS):
        assert said["effect"] == "deny" and said["message"].startswith("Boxdawn guard: ") and "not approved" in said["message"]
        assert [a["resources"] for a in said["asked"]] == [[f"{call} {body}"]]          # what the person is shown
        assert said["asked"][0]["metadata"]["required"] is True and said["asked"][0]["metadata"]["boxdawn"] is True
    assert [(s["effect"], len(s["asked"])) for s in out[4:]] == [("allow", 1)] * 4
    assert out[-1]["asked"][0]["resources"] == [ASKS[0]] and out[-1]["calls"] == 0      # the guard program is not started


def test_2_removing_a_worktree_by_force_is_asked_about(plugin):
    def remove(**more):
        return {"tool": {**own("opencode", "worktree_remove"), "input": {"directory": "/w/t1", **more}}}
    out = plugin([remove(force=True), remove(force=False), remove(), {"approves": True}, remove(force=True)])
    assert [("threw" in s, len(s["asked"])) for s in out] == [(True, 1), (False, 0), (False, 0), (False, 0), (False, 1)]
    assert out[0]["asked"][0]["resources"] == ["/w/t1"] and out[0]["asked"][0]["metadata"]["required"] is True


def test_2_the_other_calls_of_opencodes_own_api_are_left_to_opencode(plugin):
    calls = ("GET /api/project", "GET /api/project/p1", "POST /api/session", "POST /api/session/ses_1/prompt", "POST /api/worktree",
             "GET /api/session/ses_1/message", "GET /api/worktree", "POST /api/experimental/automation", "GET /api/command")
    out = plugin([own_api(c, "{}") for c in calls] + [own_api(c, effect="deny") for c in ASKS] + [own_api(ASKS[0], effect="ask")])
    assert [(s["effect"], s["asked"]) for s in out[:-1]] == [("allow", [])] * len(calls) + [("deny", [])] * 3
    assert out[-1]["effect"] == "deny" and len(out[-1]["asked"]) == 1


def test_a_shell_command_is_judged_as_before(plugin):
    out = plugin([{"tool": {"tool": "shell", "info": {"name": "shell"}, "codemode": False, "sessionID": "s", "agent": "build",
                            "messageID": "m", "id": "c", "input": {"command": "git push --force origin main"}}},
                  {"tool": {"tool": "shell", "info": {"name": "shell"}, "codemode": False, "input": {"command": "git status"}}}],
                 rules=DENY)
    assert [refused(s) for s in out] == [True, False] and [s["calls"] for s in out] == [1, 2]


def test_2_the_files_the_edit_permission_says_a_patch_deletes_are_judged_as_deleted(plugin):
    def edit(path, status):
        return {"permission": {"action": "edit", "resources": [path], "effect": "allow", "sessionID": "s", "agent": "build",
                               "metadata": {"filepath": path, "files": [{"file": path, "status": status}]}}}
    out = plugin([edit("/work/other/a.txt", "deleted"), edit("/work/other/a.txt", "modified"), edit("src/a.ts", "deleted"),
                  {"permission": {"action": "edit", "resources": ["/work/other/a.txt"], "effect": "allow"}}])
    assert [s["effect"] for s in out] == ["deny", "allow", "allow", "allow"]
    assert "`patch` reaches outside the project" in out[0]["message"] and "not approved (asked)" in out[0]["message"]


def test_1_a_patch_that_deletes_a_file_outside_the_project_is_refused(plugin):
    def patch(path):
        return {"v1": {"input": {"tool": "apply_patch"},
                       "output": {"args": {"patchText": f"*** Begin Patch\n*** Delete File: {path}\n*** End Patch"}}}}
    out = plugin([patch("/work/other/a.txt"), patch("src/a.ts")])
    assert [refused(s) for s in out] == [True, False]
