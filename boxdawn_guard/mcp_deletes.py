"""A connected server's tool (MCP) that deletes something, asked about with no rule file, in Claude Code:
`bdxguard mcp-hook` as a `PreToolUse` hook of the plugin.

The guard makes no copy before such a call and cannot bring back what it deletes: most of these servers keep
their things elsewhere, and one that works on this machine (Docker, files) is not known from its name.

- By the tool's own name: a word of it says that something is deleted (`delete_project`, `drop-database`,
  `pods_delete`, `API-delete-a-block`). A name that only reads (`list_delete_requests`), a browser's tools
  (`browser_cookie_delete`) and a cache are left out.
- By the statement, for a tool whose name says it runs one (`execute_sql`, `apply_migration`, `query`): the
  patterns a database client's statement is held against on a shell line. A shell line is denied for it;
  here it is asked about.

A name is what the server says of its tool: one with a harmless name can delete, and is not seen. Sending,
posting and sharing are not asked about: that is what many of these servers are for, and a rule file
(`tool_policy`) can name them. `remove` (a label, a reaction) counts only for a thing that holds others
(`remove_volume`), and not where something is taken from it (`remove_user_from_project`).

The hook's matcher holds every name this module may ask about, and few others: a call whose name it does
not fit starts no program. It looks for the word after the server's part, so that a server named `mysql` or
`dropbox` does not start one for every call. The line has no `onFailure`: with the program gone the calls go on.

Never raises: anything unexpected is no answer.
"""
from __future__ import annotations

import json
import os
import re
import sys

HOOK_ARG = "mcp-hook"


def _cased(*said: str) -> str:
    """Each word as `drop`, `Drop` and `DROP`: a matcher tells capitals apart, and `words` does not."""
    return "|".join(f"[{w[0].upper()}{w[0]}]{w[1:]}|{w.upper()}" for w in said)


MATCHER = (f"mcp__.+__.*(?:{_cased('delete', 'destroy', 'drop', 'purge', 'truncate', 'wipe', 'erase', 'terminate')}|"
           f"{_cased('uninstall', 'flush', 'reset', 'sql', 'query', 'migration')}|(?:{_cased('remove', 'empty')}).*"
           f"(?:{_cased('volume', 'container', 'database', 'db', 'bucket', 'table', 'schema', 'project', 'repo', 'cluster')}|"
           f"{_cased('namespace')})).*")
DELETES, STATEMENT = "mcp.deletes", "mcp.statement"

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_TAKES = frozenset({"delete", "destroy", "drop", "purge", "truncate", "wipe", "erase", "terminate", "uninstall",
                    "flushall", "flushdb"})
_READS = frozenset({"get", "list", "read", "search", "describe", "show", "find", "check", "preview", "count"})
_RESET = frozenset({"branch", "database", "db", "schema", "project", "parent"})  # `reset_branch`, `reset_from_parent`
_HOLDS = re.compile(r"(?:volume|container|database|db|bucket|table|schema|project|repo|cluster|namespace)s?|repositor(?:y|ies)")

# A quoted text, whole; a quoted name, whole; a comment to the end of its line.
_QUIET = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--(?=\s|$)[^\n]*")
# With one of these outside a quoted text and a comment, where the next quoted text ends depends on the database, or
# a quoted text may be run (`dblink_exec('...')`). Inside one they are only text. A quoted text stands as `''` here,
# so that `--'` and Oracle's `q'[...]'` are seen.
_NOT_SURE = re.compile(r"[#$`\[]|/\*|//|--\S|\bn?q''|\b\w*exec\w*|\b(?:prepare|do)\b", re.IGNORECASE)
# These are not sure inside one either: a backslash, a line's end that only some databases take, BigQuery's quotes.
_NEVER_SURE = re.compile(r"\\|\r(?!\n)|'{3}|\"{3}")
_STARTS = re.compile(r"(?:^|;)(?:[\s(]|--[^\n]*\n)*(?:drop|truncate|delete|alter|with|begin|explain|do|exec|execute|"
                     r"flushall|flushdb)\b", re.IGNORECASE)
_DEEPEST = 16

_SAID = {
    DELETES: ("`{tool}` of the connected server `{server}` deletes or ends something, going by its name, and the guard "
              "makes no copy of it first",
              "연결된 서버 `{server}` 의 도구 `{tool}`: 이름으로 보아 무언가를 지우거나 끝냅니다. 차단기는 그 전에 사본을 "
              "만들지 않습니다"),
    STATEMENT: ("`{tool}` of the connected server `{server}` runs a statement that deletes data, and the guard makes "
                "no copy of it first",
                "연결된 서버 `{server}` 의 도구 `{tool}`: 데이터를 지우는 문장을 실행합니다. 차단기는 그 전에 사본을 "
                "만들지 않습니다"),
}


def enabled(env=None) -> bool:
    env = os.environ if env is None else env
    return (env.get("CLAUDE_PLUGIN_OPTION_MCP_DELETES") or "").lower() not in ("false", "0", "no")


def words(tool: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(tool)]


def deletes(tool: str) -> bool:
    """Whether the tool's own name says that it deletes something."""
    said = words(tool)
    if not said or said[0] == "browser" or "drag" in said:
        return False
    at = [i for i, w in enumerate(said) if w in _TAKES or w == "reset" and _RESET & set(said[i + 1:])
          or w in ("remove", "empty") and said[i + 1:] and _HOLDS.fullmatch(said[-1]) and "from" not in said]
    if not at or said[at[0]] == "purge" and {"cache", "caches"} & set(said):
        return False
    return not (_READS & set(said[:at[0]]) and "and" not in said[:at[0]])


def _texts(value, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if depth >= _DEEPEST or not isinstance(value, (list, dict)):
        return []
    return [text for v in (value.values() if isinstance(value, dict) else value) for text in _texts(v, depth + 1)]


def _statement(text: str) -> str:
    """The text with its quoted texts emptied and its comments out, where it is sure what those are."""
    bare = _QUIET.sub(lambda m: " " if m[0][0] == "-" else "''", text)
    if not _NEVER_SURE.search(text) and not _NOT_SURE.search(bare):
        text = _QUIET.sub(lambda m: "''" if m[0][0] == "'" else " " if m[0][0] == "-" else m[0], text)
    return re.sub(r"(?i)\btruncate\(", "(", text)  # the function on a number, not the statement


def _uncommented(text: str) -> str:
    """The text without its `/* ... */`; one that is not closed stays."""
    first, *rest = text.split("/*")
    return first + "".join(after if closed else piece for piece in rest for _, closed, after in [piece.partition("*/")])


def deletes_data(tool: str, tool_input) -> bool:
    """Whether a tool whose name says it runs a statement is given one that deletes."""
    said = set(words(tool))
    sure = any(w.endswith("sql") or w in ("migration", "migrations") for w in said)  # `pg_psql`, `mysql_query`
    if not sure and "query" not in said:
        return False
    texts = [_statement(t) for t in _texts(tool_input)]
    if not sure:  # `query-docs`, with a question in words: only what starts as a statement does
        texts = [t for t in texts if _STARTS.search(_uncommented(t))]
    if not texts:
        return False
    from boxdawn_guard.command_rules_source import default_command_rules
    patterns = default_command_rules().db_destructive
    return any(re.search(pattern, t, re.IGNORECASE) for t in texts for pattern in patterns)


def judge(payload) -> tuple[str, str, str] | None:
    """(the rule, the server, the tool) for a call that is asked about, or None."""
    from boxdawn_guard.tool_policy import mcp_splits
    name = payload.get("tool_name")
    cuts = mcp_splits(name)
    if not cuts or len(name) > 300:
        return None
    given = payload.get("mcp_server")
    given = given.get("name") if isinstance(given, dict) else None
    server, tool = cuts[0]
    if isinstance(given, str):
        written = re.sub(r"[^A-Za-z0-9_-]", "_", given)
        server, tool = next(((s, t) for s, t in cuts if s in (given, written)), cuts[0])
    if deletes(tool):
        return DELETES, server, tool
    return (STATEMENT, server, tool) if deletes_data(tool, payload.get("tool_input")) else None


def answer(payload, *, env=None):
    """The hook's output for this call, or None for none."""
    env = os.environ if env is None else env
    if not isinstance(payload, dict) or not enabled(env):
        return None
    met = judge(payload)
    if met is None:
        return None
    from boxdawn_guard import policy_hook
    from boxdawn_guard.settings_paths import UNATTENDED_MODES
    rule, server, tool = met
    korean = policy_hook._korean(env)
    said = [_SAID[rule][korean].format(server=policy_hook._plain(server), tool=policy_hook._plain(tool))]
    decision, escalated = "ask", False
    if payload.get("permission_mode") in UNATTENDED_MODES:
        decision, escalated = "deny", True
        said.append(policy_hook._NOBODY_KO if korean else policy_hook.NOBODY)
    elif (env.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes"):
        decision, escalated = "deny", True
        said.append(policy_hook._TOLD_KO if korean else policy_hook.TOLD)
    policy_hook._record(env, "mcp", decision, ((rule, "ask"),), escalated)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": "Boxdawn guard: " + "; ".join(said)}}


def main() -> int:
    """The hook: one JSON object when there is a decision, else nothing; exit 0 whatever happens."""
    try:
        from boxdawn_guard.policy_hook import read_input
        out = answer(read_input(sys.stdin.buffer))
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))
    except Exception:  # noqa: BLE001 - see the module docstring
        pass
    return 0
