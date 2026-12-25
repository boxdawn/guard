"""A `DELETE FROM` is read with the `where` of its own statement, and each statement a database client is given is
read on its own, in whatever way it is given."""
from __future__ import annotations

import io
import json
import re
import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

ALL, ONE, SELECT = "DELETE FROM users", "DELETE FROM users WHERE id = 1", "SELECT 1 FROM a WHERE b = 2"


def rules(command):
    v = evaluate(command, cwd="/work/proj", home="/home/me", rules=default_command_rules())
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    f'psql -c "{ALL}; {SELECT}"',
    f'psql -c "{SELECT}; {ALL}; {SELECT}"',
    f"psql <<'EOF'\n{ALL};\n{SELECT};\nEOF",
    f'echo "{ALL}; {SELECT}" | psql',
    f'psql -c "{ALL}" -c "{SELECT}"',
    f'psql --command="{ALL}" --command="{SELECT}"',
    f'psql --command "{ALL}" --command "{SELECT}"',
    f'mysql app -e "{ALL}" -e "{SELECT}"',
    f'mysql --execute="{ALL}" --execute="{SELECT}"',
    f'sqlite3 app.db "{ALL}" "{SELECT}"',
    f'mysql app -e"{ALL}"',
    f'psql -Atc"{ALL}" -c"{SELECT}"',
    f'sqlcmd -Q"{ALL}"',
    'mysql app -e"DROP TABLE users"',
    # a `where` in a comment or in a quoted text is not the statement's
    f"psql <<'EOF'\n{ALL} /* WHERE id = 1 */;\nEOF",
    f"psql <<'EOF'\n{ALL} -- WHERE id = 1\n;\nEOF",
    f"psql <<'EOF'\n{ALL} /* ; */; {SELECT}\nEOF",
    f"psql <<'EOF'\n{ALL} /* a */; SELECT /* b */ 1 FROM a WHERE b = 2\nEOF",
    f"psql <<'EOF'\n{ALL} -- a\n; SELECT 1 -- b\nFROM a WHERE b = 2\nEOF",
    f"psql -c \"{ALL} 'x WHERE y'\"",
    "psql <<'EOF'\nDELETE FROM \"a; SELECT 1 WHERE b\";\nEOF",
    "mysql <<'EOF'\nDELETE FROM `a where b`;\nEOF",
    f"psql <<'EOF'\n{ALL} /* never closed; WHERE id = 1\nEOF",
])
def test_a_where_of_another_statement_does_not_count(command):
    decision, found = rules(command)
    assert decision == "deny" and "db.destructive" in found


@pytest.mark.parametrize("command", [
    f'psql -c "{ONE}"',
    f'psql -c "{ONE}; {ONE}"',
    f'psql -c "{ONE}" -c "{SELECT}"',
    f'mysql app -e"{ONE}"',
    f"psql <<'EOF'\nDELETE FROM users\n  USING old\n  WHERE old.id = users.id;\nEOF",
    # A `;` in a quoted text ends nothing.
    "psql -c \"DELETE FROM a USING (VALUES (';')) v WHERE a.b = v.column1\"",
    "psql -c \"DELETE FROM a WHERE b = 'x;y'\"",
    f"psql -v who=\"it's\" -c \"{ONE}\"",
    # nor does one in a comment or in a quoted name
    "psql <<'EOF'\nDELETE FROM u /* old; rows */ WHERE id = 1;\nEOF",
    "psql <<'EOF'\nDELETE FROM u -- old; rows\nWHERE id = 1;\nEOF",
    "psql <<'EOF'\nDELETE FROM u /* it's */ WHERE id = 1;\nEOF",
    "psql <<'EOF'\nDELETE FROM \"we;ird\" WHERE id = 1;\nEOF",
    "mysql <<'EOF'\nDELETE FROM `we;ird` WHERE id = 1;\nEOF",
    "sqlcmd <<'EOF'\nDELETE FROM [we;ird] WHERE id = 1;\nEOF",
    "psql -c 'DELETE FROM a WHERE b = c[1] - d / 2'",
    "psql -c 'DELETE FROM a USING b WHERE a.x-b.x > 1 / 2'",
    "psql -Upsql -c 'SELECT 1'",
])
def test_with_its_own_where_it_gets_no_decision(command):
    assert rules(command)[0] is None


@pytest.mark.parametrize("text", ["DELETE FROM t " + "[" * 50000, "DELETE FROM t " + "[] " * 20000 + "[ ' " * 20000 + "WHERE a = 1"])
def test_many_brackets_never_closed_are_looked_ahead_for_once(text):
    pattern = next(p for p in default_command_rules().db_destructive if "delete" in p)
    began = time.perf_counter()
    assert re.search(pattern, text, flags=re.I) if "WHERE" not in text else not re.search(pattern, text, flags=re.I)
    assert time.perf_counter() - began < 2


@pytest.mark.parametrize("piece", ["DELETE FROM t 'x' ", "DELETE FROM t /* a */ - b / c [d] ", "DELETE FROM t /* a ' [ - "])
def test_a_long_text_is_read_in_time(piece):
    # No `;` between them: each is looked for a `where` up to the end.
    text = piece * 1500 + "WHERE a = 1"
    began = time.perf_counter()
    rules(f"psql <<'EOF'\n{text}\nEOF")
    assert time.perf_counter() - began < 5


def _answer(monkeypatch, command):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/work/proj"}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    command_hook.main()
    said = out.getvalue().strip()
    return (json.loads(said).get("hookSpecificOutput") or {}).get("permissionDecision") if said else None


@pytest.mark.parametrize("command, expected", [
    (f'psql -c "{ALL}"', "deny"),  # as before
    (f'psql -c "{ALL}; SELECT 1 FROM a WHERE b"', "deny"),
    (f'psql -c "{ALL}" -c "SELECT 1 FROM a WHERE b"', "deny"),
    (f'psql -c"{ALL}"', "deny"),
    ('mysql -e"DROP TABLE users"', "deny"),
    (f'psql -c "{ONE}"', None),
])
def test_through_the_hook(monkeypatch, command, expected):
    assert _answer(monkeypatch, command) == expected
