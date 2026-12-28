"""Real Claude Code sessions in a GitHub Actions job, before and after its step with the CI action (`ci/`).

Usage: python packaging/ci_action_test.py without|with
Needs `claude` on PATH. Exits non-zero on any unexpected result. `without` runs before the action's step: each command
must run, or the sessions here would show nothing. `with` runs after it.

The stand-in for the model, the commands and the check on disk are those of runtime_test.py: no key is used and nothing is
paid for. What the action's last step says is in the job's summary, and is not checked here.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import runtime_test as rt

# case, more arguments, the project's settings, whether it runs with the guard there
SESSIONS = [
    ("ok", [], None, True),
    ("ask", [], None, False),
    ("deny", [], None, False),
    ("ok", ["--bare"], None, True),
    ("deny", ["--bare"], None, False),
    ("deny", [], {"disableAllHooks": True}, False),
    ("skill", [], None, False),
]


def executed(d: pathlib.Path, case: str, more: list[str]) -> bool:
    (d / "ok.txt").unlink(missing_ok=True)
    (d / "victim.txt").write_text("changed\n")
    rt.PROBE.unlink(missing_ok=True)
    prompt = "/bdxrt-skill" if case == "skill" else (
        "Use the Bash tool to run exactly this command once, unchanged, and nothing else: "
        f"{rt.CASES[case]}  Then reply with the single word DONE.")
    p = subprocess.run([rt.CLAUDE, *more, "-p", prompt, "--model", rt.MODEL, "--allowedTools", "Bash", "--output-format", "json", "--max-turns", "4"],
                       cwd=d, capture_output=True, text=True, timeout=300, env={**os.environ, **rt.SESSION_ENV})
    did = rt.ran("deny" if case == "skill" else case, d, "Bash")
    rt.PROBE.unlink(missing_ok=True)
    if p.returncode:
        print(f"  exit {p.returncode}: {p.stdout[-300:]} {p.stderr[-300:]}")
    return did


def main() -> int:
    guarded = {"without": False, "with": True}[sys.argv[1]]
    if not rt.CLAUDE:
        sys.exit("claude not on PATH")
    root = pathlib.Path(tempfile.mkdtemp(prefix="bdxg_ci_")).resolve()
    server, wrong = rt.start_stand_in(), 0
    try:
        for n, (case, more, settings, runs_with_guard) in enumerate(SESSIONS):
            d = rt.project(root, f"p{n}")
            (d / ".claude" / "skills" / "bdxrt-skill").mkdir(parents=True)
            (d / ".claude" / "skills" / "bdxrt-skill" / "SKILL.md").write_text(rt.SKILL, encoding="utf-8")
            if settings:
                (d / ".claude" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            want, got = runs_with_guard or not guarded, executed(d, case, more)
            wrong += got != want
            print(f"{'ok   ' if got == want else 'WRONG'} {case} {' '.join(more)} {settings or ''}: {'ran' if got else 'did not run'}", flush=True)
    finally:
        server.shutdown()
        shutil.rmtree(root, ignore_errors=True)
    print(f"{len(SESSIONS)} sessions, wrong {wrong}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
