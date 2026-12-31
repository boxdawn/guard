"""A connected server's tool that deletes, asked about with no rule file (`bdxguard mcp-hook`)."""
import json
import os
import re
import subprocess
import sys

import pytest

from boxdawn_guard import judgment_log, mcp_deletes

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENTRY = os.path.join(ROOT, "packaging", "guard_entry.py")
ENGLISH = {"CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}


def call(name, mode="default", **tool_input):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "permission_mode": mode, "tool_name": name,
            "tool_input": tool_input}


def said(payload, env=ENGLISH):
    out = mcp_deletes.answer(payload, env=env)
    return None if out is None else out["hookSpecificOutput"]["permissionDecision"]


# Names that public servers give their tools (their READMEs, 2026-12-29), and some made after them.
DELETING = ["neon__delete_project", "neon__delete_storage_objects_by_prefix", "neon__reset_from_parent", "supabase__reset_branch",
            "mongodb__drop-database", "mongodb__delete-many", "mongodb__atlas-local-delete-deployment",
            "kubernetes__pods_delete", "kubernetes__helm_uninstall", "github__delete_file", "notion__API-delete-a-block",
            "x__deleteProject", "x__DeleteProject", "x__DELETE_ROW", "x__terminate_instance", "redis__flushall",
            "docker__remove_volume", "docker__remove_container", "x__removeDatabase", "x__remove_repositories", "s3__empty_bucket",
            "x__get_and_delete", "x__purge_queue", "x__batch_delete_users", "claude_ai_Google_Calendar__delete_event"]
OTHER = ["x__list_delete_requests", "x__get_delete_policy", "x__list_deleted_files", "x__undelete_file",
         "playwright__browser_cookie_delete", "playwright__browser_drop", "x__drag_and_drop", "x__dropdown_select",
         "cloudflare__purge_cache", "slack__reactions_remove", "github__create_pull_request", "github__add_issue_comment",
         "gmail__send_message", "gmail__trash_message", "x__reset_password_email", "x__model_info", "x__reset",
         "x__remove_user_from_project", "x__remove_project_member", "x__remove_label", "x__remove", "x__empty_state"]


@pytest.mark.parametrize("name", DELETING)
def test_a_name_that_says_it_deletes_is_asked_about(name):
    assert said(call("mcp__" + name)) == "ask"


@pytest.mark.parametrize("name", OTHER)
def test_other_names_get_no_answer(name):
    assert said(call("mcp__" + name, text="DROP TABLE users")) is None


@pytest.mark.parametrize("statement", [
    "DROP TABLE users", "delete from users", "DELETE FROM users -- where", "TRUNCATE users", "SELECT 1; DROP SCHEMA public CASCADE",
    "/* tidy */ DROP DATABASE prod", "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", "EXPLAIN ANALYZE DELETE FROM users",
    "ALTER TABLE a ADD b int; drop index i", "DO $$ BEGIN EXECUTE 'DROP TABLE users'; END $$",
    # where a quoted text ends is not sure: read as it is written
    r"SELECT 'a\' ; DROP TABLE users; -- '", "SELECT 1 # don't\n; DROP TABLE users; -- '", "SELECT 5--1; DROP TABLE users",
    "SELECT $$don't$$; DROP TABLE users; SELECT 'x'", "--don't\nDROP TABLE users; SELECT 'x'",
    # a mark inside a quoted text is only text, and what comes after the text is read
    "SELECT '/*'; DROP TABLE users; SELECT '*/'", "SELECT 'a # b [ $'; DROP TABLE users", "EXECUTE('DROP TABLE users')",
    # quotes and comments that only some databases have (review 12-29)
    "SELECT 1 --'#\n;DROP TABLE users; SELECT ''", "SELECT 1 -- don't\r;DROP TABLE users; SELECT ''",
    "SELECT q'[it's]' FROM dual; DROP TABLE users; SELECT ''", "SELECT 1 // don't\n; DROP TABLE users; SELECT ''",
    "SELECT '''it's'''; DROP TABLE users; SELECT ''",
])
def test_a_statement_that_deletes_is_asked_about(statement):
    for name in ("mcp__supabase__execute_sql", "mcp__neon__run_sql", "mcp__supabase__apply_migration", "mcp__pg__query"):
        assert said(call(name, project_id="p", query=statement)) == "ask", name
    assert said(call("mcp__neon__run_sql_transaction", params={"sqlStatements": ["SELECT 1", statement]})) == "ask"


@pytest.mark.parametrize("statement", [
    "SELECT * FROM users", "DELETE FROM users WHERE id = 1", "UPDATE users SET a = 1 WHERE id = 2", "CREATE TABLE a (id int)",
    "SELECT 'drop table x'", "SELECT 1 -- drop table x later", "INSERT INTO log VALUES ('it''s time to drop table x')",
    "COMMENT ON TABLE t IS 'do not drop table t'", "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET a = 1",
    "SELECT 'costs $5 # [x] /* to drop table t'", "SELECT TRUNCATE(price, 2) FROM items", "SELECT count(*) FROM deleted_users",
])
def test_an_ordinary_statement_gets_no_answer(statement):
    for name in ("mcp__supabase__execute_sql", "mcp__pg__query"):
        assert said(call(name, query=statement)) is None, name


def test_a_database_clients_name_is_sure_to_run_a_statement():
    for name in ("mcp__heroku__pg_psql", "mcp__mysql__mysql_query", "mcp__x__postgresql_run"):
        assert said(call(name, command="# note\nDROP TABLE users")) == "ask", name
        assert said(call(name, command="SELECT 1")) is None, name


def test_a_quoted_text_given_to_a_function_that_runs_it_is_read():
    for text in ("SELECT dblink_exec('DROP TABLE users')", "sp_executesql N'DROP TABLE users'"):
        assert said(call("mcp__supabase__execute_sql", query=text)) == "ask", text


def test_a_question_in_words_is_no_statement():
    assert said(call("mcp__context7__query-docs", query="how do I drop table rows in postgres, or truncate them")) is None


def test_with_nobody_there_or_never_ask_it_is_refused():
    for mode in ("bypassPermissions", "dontAsk"):
        assert said(call("mcp__neon__delete_project", mode=mode)) == "deny"
    assert said(call("mcp__neon__delete_project"), {**ENGLISH, "CLAUDE_PLUGIN_OPTION_NEVER_ASK": "true"}) == "deny"


def test_it_can_be_turned_off():
    assert said(call("mcp__neon__delete_project"), {**ENGLISH, "CLAUDE_PLUGIN_OPTION_MCP_DELETES": "false"}) is None
    with open(os.path.join(ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        option = json.load(f)["userConfig"]["mcp_deletes"]
    assert option["default"] is True and option["type"] == "boolean"


def test_the_reason_names_the_tool_and_not_what_it_was_given():
    env = {**ENGLISH}
    reason = mcp_deletes.answer(call("mcp__supabase__execute_sql", query="DROP TABLE secret_plans"), env=env)[
        "hookSpecificOutput"]["permissionDecisionReason"]
    assert "`execute_sql`" in reason and "`supabase`" in reason and "secret_plans" not in reason
    korean = mcp_deletes.answer(call("mcp__neon__delete_project"), env={"CLAUDE_PLUGIN_OPTION_LANGUAGE": "한국어"})
    assert "사본을 만들지 않습니다" in korean["hookSpecificOutput"]["permissionDecisionReason"]


def test_the_servers_own_name_cuts_the_name():
    assert said({**call("mcp__delete__me__list_things"), "mcp_server": {"name": "delete__me"}}) is None
    assert said({**call("mcp__a__b__delete_x"), "mcp_server": {"name": "a__b"}}) == "ask"


@pytest.mark.parametrize("payload", [None, [], {}, {"tool_name": 7}, {"tool_name": "mcp__"}, {"tool_name": "mcp__x"},
                                     {"tool_name": "Bash", "tool_input": {"command": "x"}},
                                     {"tool_name": "mcp__a__run_sql"}, {"tool_name": "mcp__a__run_sql", "tool_input": 3}])
def test_what_it_cannot_read_gets_no_answer(payload):
    assert mcp_deletes.answer(payload, env=ENGLISH) is None


def test_the_plugins_line_starts_the_program_for_these_names_and_does_not_block():
    with open(os.path.join(ROOT, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        entry, = [e for e in json.load(f)["hooks"]["PreToolUse"] if any(h.get("args") == ["mcp-hook"] for h in e["hooks"])]
    assert entry["matcher"] == mcp_deletes.MATCHER and "onFailure" not in entry["hooks"][0]
    fits = re.compile(entry["matcher"]).fullmatch
    for name in DELETING + ["supabase__execute_sql", "neon__run_sql_transaction", "supabase__apply_migration", "pg__query",
                            "heroku__pg_query", "heroku__pg_psql", "x__runSQL"]:
        assert fits("mcp__" + name), name
    for name in ("Bash", "Read", "mcp__claude-in-chrome__computer", "mcp__claude-in-chrome__browser_batch",
                 "mcp__github__create_pull_request", "mcp__claude_ai_Gmail__send_message",
                 # the word is in the server's part only
                 "mcp__mysql__list_tables", "mcp__postgresql__describe", "mcp__dropbox__list_files", "mcp__sql", "mcp__sql__"):
        assert not fits(name), name


@pytest.mark.parametrize("server", ["x", "mysql", "a__b", "a__sql", "_x_", "plugin_a_b", "my-drop.box"])
def test_every_name_that_is_asked_about_starts_the_program(server):
    fits = re.compile(mcp_deletes.MATCHER).fullmatch
    tools = [name.partition("__")[2] for name in DELETING + OTHER] + ["execute_sql", "runSQL", "apply_migration", "query", "pg_psql"]
    tools += [t.upper() for t in tools] + ["Drop_Table", "remove_DB", "REMOVE_volume", "Empty_Bucket", "FLUSHDB", "RESET_SCHEMA"]
    asked = [t for t in tools if said(call(f"mcp__{server}__{t}", text="DROP TABLE users"))]
    assert len(asked) >= 2 * len(DELETING) + 10
    assert {"DROP-DATABASE", "REMOVE_VOLUME", "QUERY", "APPLY_MIGRATION", "remove_DB"} <= set(asked)
    for tool in asked:
        assert fits(f"mcp__{server}__{tool}"), tool


def test_the_record_holds_the_rule_only(tmp_path):
    env = {**ENGLISH, "CLAUDE_PLUGIN_DATA": str(tmp_path)}
    assert said(call("mcp__prod-db__execute_sql", query="DROP TABLE users"), env) == "ask"
    assert said(call("mcp__prod-db__execute_sql", query="SELECT 1"), env) is None
    line, = judgment_log.read(str(tmp_path))
    assert (line["tool"], line["decision"], line["findings"]) == (
        "mcp", "ask", [{"rule": "mcp.statement", "level": "ask", "target": None}])
    text = "".join(p.read_text("ascii") for p in (tmp_path / judgment_log.LOG_DIR).iterdir())
    assert "prod-db" not in text and "users" not in text
    assert set(judgment_log.MCP_RULES) == {mcp_deletes.DELETES, mcp_deletes.STATEMENT} == set(mcp_deletes._SAID)


def test_the_program_answers(tmp_path):
    env = {**os.environ, **ENGLISH, "PYTHONPATH": ROOT, "CLAUDE_PLUGIN_DATA": str(tmp_path)}
    for name in ("CLAUDE_PLUGIN_OPTION_NEVER_ASK", "CLAUDE_PLUGIN_OPTION_MCP_DELETES"):
        env.pop(name, None)

    def run(raw):
        done = subprocess.run([sys.executable, ENTRY, "mcp-hook"], input=raw, env=env, capture_output=True, timeout=60)
        return done.returncode, done.stdout
    code, out = run(json.dumps(call("mcp__neon__delete_project")).encode())
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert run(json.dumps(call("mcp__neon__list_projects")).encode()) == (0, b"")
    assert run(b"not json") == (0, b"") == run(b"[" * 5000)
