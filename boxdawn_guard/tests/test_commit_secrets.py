"""`git add` and `git commit` that would put a real key into git. Every key here is made up as the test
runs, so that none is written in this file."""
from __future__ import annotations

import json
import os
import random
import shutil
import string
import subprocess
import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, commit_secrets, messages_ko  # noqa: E402

RND = random.Random(7)
WORDS = string.ascii_letters + string.digits


def rnd(n, letters=WORDS):
    while True:
        out = "".join(RND.choice(letters) for _ in range(n))
        if not commit_secrets._MADE_UP.search(out) and not commit_secrets._NOT_A_VALUE.search(out) \
                and len(set(out)) >= min(12, n - 4) and any(c.isdigit() for c in out + "0" * letters.isalpha()):
            return out


def pem(kind="RSA "):
    lines = "\n".join(rnd(64) for _ in range(4))
    return f"-----BEGIN {kind}PRIVATE KEY-----\n{lines}\n-----END {kind}PRIVATE KEY-----\n"


KEYS = {
    "Anthropic": lambda: "sk-ant-" + "api03-" + rnd(80),
    "OpenAI": lambda: "sk-" + "proj-" + rnd(60),
    "GitHub": lambda: "gh" + "p_" + rnd(36),
    "GitLab": lambda: "gl" + "pat-" + rnd(20),
    "AWS": lambda: "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567"),
    "Slack": lambda: "xox" + "b-" + rnd(12, string.digits.replace("0", "")) + "-" + rnd(24),
    "Stripe live": lambda: "sk_" + "live_" + rnd(24),
    "npm": lambda: "npm" + "_" + rnd(36),
    "PyPI": lambda: "pypi-" + "AgEIcHlwaS5vcmc" + rnd(60),
    "Hugging Face": lambda: "hf" + "_" + rnd(34, string.ascii_letters),
    "SendGrid": lambda: "SG" + "." + rnd(22) + "." + rnd(43),
    "Supabase": lambda: "sb_" + "secret_" + rnd(31),
    "Telegram": lambda: rnd(9, string.digits.replace("0", "")) + ":" + "AA" + rnd(33),
    "private": pem,
}


class Repo:
    def __init__(self, path, template=None):
        self.path = path
        if template is not None:
            shutil.copytree(template.path, path)
            return
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q")
        with open(path / ".git" / "config", "a", encoding="utf-8") as f:
            f.write("[user]\n\tname = t\n\temail = t@t\n[core]\n\tautocrlf = false\n[commit]\n\tgpgsign = false\n"
                    # no clean-up in the background after a commit: a copy of the template made meanwhile
                    # fails on its `objects/maintenance.lock` (see `test_undo._git`)
                    "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.path), *args], check=True, capture_output=True).stdout.decode()

    def write(self, name, text, encoding="utf-8"):
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode(encoding))

    def commit(self, *names):
        self.git("add", "-f", "--", *names)
        self.git("commit", "-q", "-m", "x")


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    made = Repo(tmp_path_factory.mktemp("template") / "work")
    made.write("README.md", "hello\n")
    made.commit("README.md")
    return made


@pytest.fixture
def repo(tmp_path, monkeypatch, template):
    monkeypatch.setattr(commit_secrets, "SECONDS", 60.0)  # a slow runner: a test about the time sets its own
    return Repo(tmp_path / "work", template)


def said(repo, command, tool="Bash", cwd=None):
    out = command_hook.decide({"tool_name": tool, "tool_input": {"command": command},
                               "cwd": str(cwd or repo.path), "permission_mode": "default"})
    return (out or {}).get("hookSpecificOutput", {})


def held(repo, command, **more):
    out = said(repo, command, **more)
    return out.get("permissionDecision") == "deny" and "into git" in out["permissionDecisionReason"]


# ── held ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("whose", KEYS)
def test_each_kind_of_key_is_held_and_never_shown(repo, whose):
    key = KEYS[whose]()
    repo.write("app.py", f"KEY = '{key}'\n")
    out = said(repo, "git add app.py")
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    assert f"real-looking {whose} key" in reason and "`app.py`" in reason
    assert not any(part in reason for part in key.split("\n") if len(part) > 5)
    assert command_hook.last_rules() == {"secret.commit"}
    repo.git("add", "app.py")
    assert held(repo, "git commit -m 'add app'")


@pytest.mark.parametrize("command", [
    "git add .", "git add -A", "git add --all", "git add src", "git add src/app.py", "git add ./src/app.py",
    "git add src/*.py", "git stage .", "git add -- src/app.py", "git add -v .", "cd src && git add .",
    "cd src && git add app.py", "cd src && git add -A", "git -C src add app.py", "git -C src add .", "git add :/",
    "npm test && git add -A && git commit -m wip", "git checkout -b new && git add -A", "git add . ; git commit -m x",
    "git status && git diff && git add src/app.py && git commit -m 'x'", "(git add .)", "bash -c 'git add .'",
    "git -c user.name=x add .", "git add README.md src/app.py", "git add . && git commit -m 'fix src/app.py'",
    "git add -A && git commit -m \"$(cat <<'EOF'\nchange src/app.py and .gitignore\nEOF\n)\"",
])
def test_the_ways_a_new_file_goes_in(repo, command):
    repo.write("src/app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert held(repo, command)


@pytest.mark.parametrize("command", [
    "git commit -am x", "git commit -a -m x", "git commit --all -m x", "git add -u", "git add .", "git commit app.py -m x",
    "git commit -m x -- app.py", "git commit -m x app.py", "git add app.py", "git commit -qam 'x y'",
])
def test_the_ways_a_change_to_a_file_goes_in(repo, command):
    repo.write("app.py", "KEY = ''\n")
    repo.commit("app.py")
    repo.write("app.py", f"KEY = '{KEYS['Stripe live']()}'\n")
    assert held(repo, command)


@pytest.mark.parametrize("command", [
    "git commit -m x", "git commit", "git commit --amend --no-edit", "git commit -S -m x", "git commit -s -m x",
    "git commit --message x", "git commit -m \"$MSG\"", "git commit -F msg.txt", "cd . && git commit -m x",
])
def test_what_is_staged_already(repo, command):
    repo.write("app.py", f"KEY = '{KEYS['AWS']()}'\n")
    repo.git("add", "app.py")
    assert held(repo, command)


def test_the_first_commit_of_a_repository(tmp_path, repo):
    first = Repo(tmp_path / "first")
    first.write("app.py", f"KEY = '{KEYS['npm']()}'\n")
    assert held(first, "git add . && git commit -m init")
    first.git("add", ".")
    assert held(first, "git commit -m init")


@pytest.mark.parametrize("name, text", [
    (".env", "PORT=3000\nJWT_SECRET={v}\n"), (".env.local", "export API_TOKEN=\"{v}\"\n"),
    (".env.production", "DB_PASSWORD='{v}'\r\n"), (".npmrc", "//registry.npmjs.org/:_authToken={v}\n"),
    (".aws/credentials", "[default]\naws_secret_access_key = {v}\n"), (".env", "STRIPE_KEY={v} # live\n"),
    (".env", "DATABASE_URL=postgres://app:{v}@db.host.com:5432/app\n"),
    (".git-credentials", "https://me:{v}@github.com\n"),
])
def test_a_secret_file_with_values_is_held(repo, name, text):
    repo.write(name, text.format(v=rnd(32)))
    out = said(repo, "git add -A")
    assert out["permissionDecision"] == "deny"
    assert f"real-looking secret values into git, from `{name}`" in out["permissionDecisionReason"]


def test_a_secret_file_as_windows_powershell_writes_it(repo):
    repo.write(".env", "﻿JWT_SECRET=" + rnd(32) + "\r\n", encoding="utf-16-le")
    assert held(repo, "git add .env")


def test_an_ignored_file_only_when_forced(repo):
    repo.write(".gitignore", ".env\n")
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    assert not held(repo, "git add .")
    assert held(repo, "git add -f .env")
    assert held(repo, "git add --force .env")


def test_a_name_with_spaces_and_korean(repo):
    repo.write("내 폴더/a b.py", f"KEY = '{KEYS['GitLab']()}'\n")
    assert "`내 폴더/a b.py`" in said(repo, "git add .")["permissionDecisionReason"]
    repo.git("add", ".")
    assert "`내 폴더/a b.py`" in said(repo, "git commit -m x")["permissionDecisionReason"]


def test_with_another_finding_the_line_is_refused_for_both(repo):
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    out = said(repo, "git add . && git push --force-with-lease")
    assert out["permissionDecision"] == "deny"
    assert "into git" in out["permissionDecisionReason"] and "rewrites remote history" in out["permissionDecisionReason"]


# ── let through ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("command", [
    "git status", "git diff", "git log --oneline", "git add README.md", "git add -n .", "git add --dry-run .",
    "git commit -m x", "git commit --dry-run -a", "git add $FILES", "git push", "echo git add .", "git add nothing/here",
    "git add -N .", "git add", "git --git-dir=/x/.git add .", "git add *.md", "git add docs",
    # the line takes it out itself
    "echo app.py >> .gitignore && git add .", "git add . && git reset app.py", "rm app.py && git add -A",
    "sed -i 's/a/b/' app.py && git add app.py && git commit -m x", "git add -A && git rm --cached app.py && git commit -m x",
    "cat > app.py <<'EOF'\nKEY = ''\nEOF\ngit add app.py",
])
def test_a_line_that_does_not_put_it_in(repo, command):
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert not held(repo, command)


def test_the_way_out_the_reason_names_works(repo):
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    repo.git("add", ".env")
    assert held(repo, "git commit -m x")
    for command in ("git rm --cached .env && git commit -m x", "git restore --staged .env && git commit -m x",
                    "git reset -q HEAD .env; git commit -m x"):
        assert not held(repo, command)
    repo.git("rm", "-q", "--cached", ".env")
    repo.write(".gitignore", ".env\n")
    assert not held(repo, "git add -A && git commit -m x")


@pytest.mark.parametrize("name, text", [
    (".env.example", "JWT_SECRET={v}\n"), (".env", "JWT_SECRET=\nPORT=3000\nDEBUG=true\n"),
    (".env", "JWT_SECRET=your-secret-key-goes-here-123\n"), (".env", "JWT_SECRET=change-me-in-production-9\n"),
    (".env", "NEXT_PUBLIC_API_KEY={v}\n"), (".env", "SUPABASE_ANON_KEY={v}\n"), (".env", "API_KEY=${{OTHER_KEY_1234567}}\n"),
    (".env", "API_KEY=encrypted:{v}\n"), (".env", "DB_PASSWORD=postgres\n"), (".env", "# JWT_SECRET={v}\n"),
    (".env", "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app\n"), (".env", "GIT_SHA={v}\n"),
    (".env", "DATABASE_URL=postgres://app:Zq81mPx7Lw@db:5432/app\n"), (".env", "KEY_PATH=/etc/ssl/keys/server1.key\n"),
    (".npmrc", "registry=https://registry.npmjs.org/\n//r/:_authToken=${{NPM_TOKEN_1234}}\n"),
    ("settings.py", "JWT_SECRET = '{v}'\n"), ("app.pfx", "JWT_SECRET={v}\0\n"),
])
def test_what_is_no_real_secret_in_a_secret_file(repo, name, text):
    repo.write(name, text.format(v=rnd(32)))
    assert not held(repo, "git add -A && git commit -m x")


def test_example_keys(repo):
    repo.write("a.py", "\n".join(("AK" + "IAIOSFODNN7EXAMPLE", "sk_" + "live_" + "x" * 24, "gh" + "p_" + "a" * 36,
                                  "sk-" + "proj-" + "your-key-" * 6, "npm" + "_" + "0" * 36)) + "\n")
    assert not held(repo, "git add .")


@pytest.mark.parametrize("name", ["tests/fixtures/server.key", "test/key.pem", "certs/localhost.key", "a/__tests__/k.ts",
                                  "examples/tls/key.pem", "pkg/testdata/rsa.pem", "certs/test-key.pem"])
def test_a_private_key_kept_for_tests(repo, name):
    repo.write(name, pem())
    assert not held(repo, "git add -A")


def test_a_key_git_has_already(repo):
    key = KEYS["GitHub"]()
    repo.write("app.py", f"KEY = '{key}'\na = 1\n")
    repo.commit("app.py")
    repo.write("app.py", f"KEY = '{key}'\na = 2\n")
    assert not held(repo, "git commit -am x")
    repo.write("app.py", f"a = 2\n\n\nKEY = '{key}'  # moved\n")
    assert not held(repo, "git commit -am x")
    repo.write("app.py", "a = 2\n")
    repo.write("conf.py", f"KEY = '{key}'\n")
    repo.git("add", "-A")
    assert not held(repo, "git commit -m x")  # moved to another file


def test_a_secret_file_the_project_keeps_in_git(repo):
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    repo.commit(".env")
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    assert not held(repo, "git commit -am x")
    repo.write(".env", f"JWT_SECRET={KEYS['Stripe live']()}\n")  # but a key whose form is sure
    assert held(repo, "git commit -am x")


def test_what_a_merge_brings(repo):
    main = repo.git("rev-parse", "--abbrev-ref", "HEAD").strip()
    repo.git("checkout", "-q", "-b", "other")
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    repo.commit("app.py")
    repo.git("checkout", "-q", main)
    repo.git("merge", "-q", "--no-commit", "--no-ff", "other")
    assert not held(repo, "git commit -m merge")


def test_a_file_git_takes_in_through_a_filter(repo):
    repo.write(".gitattributes", ".env filter=git-crypt\n")
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    assert not held(repo, "git add .env")


def test_a_link_and_a_repository_inside(repo, tmp_path):
    inside = Repo(repo.path / "inside")
    inside.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    out = tmp_path / "out.py"
    out.write_text(f"KEY = '{KEYS['GitHub']()}'\n")
    try:
        os.symlink(out, repo.path / "link.py")
    except OSError:
        pass  # Windows without the right to make one
    assert not held(repo, "git add .")


def test_a_folder_that_is_no_repository(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(f"KEY = '{KEYS['GitHub']()}'\n")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert said(None, "git add . && git commit -m x", cwd=tmp_path) == {}


# ── the folder each `git` runs in, and what the line did before it ─────────

@pytest.mark.parametrize("key_in, command, is_held", [
    ("app.py", "cd docs && git add . && cd ..", False), ("app.py", "(cd docs; ls); git add .", True),
    ("app.py", "cd docs && ls && cd .. && git add .", True), ("app.py", "cd docs && cd - && git add .", True),
    ("app.py", "pushd docs && popd && git add .", True), ("app.py", "cd docs | cat; git add .", True),
    ("docs/a.py", "cd docs && git add -A && git commit -m x && cd ..", True), ("docs/a.py", "cd src; cd ../docs; git add .", True),
    ("docs/a.py", "cd src && git add . ; cd ../docs", False), ("docs/a.py", "bash -c 'cd docs && git add .'", True),
    ("docs/a.py", "cd docs && bash -c 'git add .' && cd ../src", True), ("docs/a.py", "cd \"$D\" && git add .", False),
    ("docs/a.py", "(cd docs && git add .)", True), ("docs/a.py", "(cd src && git add .)", False),
    ("docs/a.py", "cd docs || exit 1; git add .", True), ("docs/a.py", "git -C docs add . && cd src", True),
])
def test_the_folder_at_that_command(repo, key_in, command, is_held):
    for folder in ("docs", "src"):
        repo.write(f"{folder}/plain.txt", "x\n")
    repo.write(key_in, f"KEY = '{KEYS['GitHub']()}'\n")
    assert held(repo, command) == is_held


@pytest.mark.parametrize("command", ["git add app.py && git commit -m x", "git add -A && git commit -m x",
                                     "git commit -am x", "git commit -m x app.py", "git add . ; git commit -m x"])
@pytest.mark.parametrize("gone", [False, True])
def test_a_file_cleaned_after_it_was_staged(repo, command, gone):
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    repo.git("add", "app.py")
    assert held(repo, "git commit -m x")
    if gone:
        (repo.path / "app.py").unlink()
    else:
        repo.write("app.py", "KEY = os.environ['KEY']\n")
    assert not held(repo, command)
    assert held(repo, "git add README.md && git commit -m x")  # what is staged still holds it


@pytest.mark.parametrize("command", [
    "git commit -m one && echo secrets/server.py >> .gitignore && git add -A && git commit -m two",
    "git commit -m one; rm secrets/server.py; git add -A", "rm -rf secrets && git add -A", "mv secrets /tmp/zz && git add -A",
    "rm -f secrets/*.py && git add -A", "echo 'secrets/' >> .gitignore && git add -A", "git clean -fdq && git add -A",
    "printf 'node_modules\\nsecrets\\n' >> .gitignore && git add .", "cat > .gitignore <<'EOF'\nx\n*.py\nEOF\ngit add .",
    "find . -name '*.py' -delete; git add .", "git add -A && git reset -q", "git add -A && git reset HEAD secrets",
])
def test_a_line_that_takes_it_out_first(repo, command):
    repo.write("secrets/server.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert not held(repo, command)


@pytest.mark.parametrize("command", [
    "echo node_modules >> .gitignore && git add -A && git commit -m init", "git rm -q old.txt && git add -A && git commit -m x",
    "git reset --soft HEAD && git add -A && git commit -m x", "git stash list && git add -A", "rm -rf dist && git add -A",
    "npx eslint lib/index.js && git add -A", "npm run build 2>&1 | tail -5; git add -A", "git reset -q && git add -A",
    "npx eslint src && git add .", "git diff src/index.js > /dev/null; git add .", "git commit -m 'fix src/index.js' ; git add .",
])
def test_a_line_that_changes_something_else_first(repo, command):
    repo.write("src/index.js", f"const k = '{KEYS['GitHub']()}'\n")
    assert held(repo, command)


def test_ignoring_a_staged_file_does_not_take_it_out(repo):
    repo.write(".env", f"JWT_SECRET={rnd(32)}\n")
    repo.git("add", ".env")
    assert held(repo, "echo .env >> .gitignore && git commit -m x")


@pytest.mark.parametrize("how", ["rename", "copy", "squash", "pick", "soft"])
def test_what_git_has_already_put_in_another_way(repo, how):
    text = f"KEY = '{KEYS['GitHub']()}'\n"
    main = repo.git("rev-parse", "--abbrev-ref", "HEAD").strip()
    if how in ("squash", "pick"):
        repo.git("checkout", "-q", "-b", "other")
    repo.write("a.py", text)
    repo.commit("a.py")
    if how == "rename":
        (repo.path / "a.py").rename(repo.path / "b.py")
    elif how == "copy":
        repo.write("b.py", "import os\n" + text)
    elif how == "soft":
        repo.git("reset", "-q", "--soft", "HEAD~1")
    else:
        repo.git("checkout", "-q", main)
        repo.git(*(("merge", "-q", "--squash", "other") if how == "squash" else ("cherry-pick", "-n", "other")))
    if how == "pick":
        repo.git("update-ref", "CHERRY_PICK_HEAD", "other")
    assert not held(repo, "git add -A && git commit -m x")


def test_a_merge_with_a_new_file_beside_it(repo):
    main = repo.git("rev-parse", "--abbrev-ref", "HEAD").strip()
    repo.git("checkout", "-q", "-b", "other")
    repo.write("b.py", "b\n")
    repo.commit("b.py")
    repo.git("checkout", "-q", main)
    repo.git("merge", "-q", "--no-commit", "--no-ff", "other")
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert held(repo, "git add -A && git commit --no-edit")


@pytest.mark.parametrize("command", ["cd tests && git add -A", "git -C tests add .", "git add ."])
def test_a_private_key_for_tests_from_inside_their_folder(repo, command):
    repo.write("tests/certs/server.key", pem())
    assert not held(repo, command)


@pytest.mark.parametrize("name", ["src/auth.spec.ts", "app/tests.py", "src/__mocks__/key.ts", "testing/k.pem"])
def test_more_places_for_tests(repo, name):
    repo.write(name, pem())
    assert not held(repo, "git add -A")


@pytest.mark.parametrize("command", ["git init && git add . && git commit -m init", "git init -q; git add -A"])
def test_a_repository_the_line_makes(tmp_path, monkeypatch, command):
    monkeypatch.setattr(commit_secrets, "SECONDS", 60.0)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    here = tmp_path / "new"
    (here / "src").mkdir(parents=True)
    (here / ".env").write_text(f"JWT_SECRET={rnd(32)}\n")
    assert "`.env`" in said(None, command, cwd=here)["permissionDecisionReason"]
    (here / ".gitignore").write_text(".env\n")
    assert said(None, command, cwd=here) == {}
    (here / "src" / "a.py").write_text(f"KEY = '{KEYS['GitHub']()}'\n")
    assert "`src/a.py`" in said(None, command, cwd=here)["permissionDecisionReason"]
    assert sorted(os.listdir(here)) == [".env", ".gitignore", "src"]


def test_a_key_staged_and_committed_by_path(repo):
    repo.write("app.py", "KEY = ''\n")
    repo.commit("app.py")
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    repo.git("add", "app.py")
    assert held(repo, "git commit app.py -m x")


def test_a_short_private_key(repo):
    repo.write("k.pem", "-----BEGIN " + "PRIVATE KEY-----\n" + rnd(64) + "\n-----END PRIVATE KEY-----\n")
    assert held(repo, "git add k.pem")


@pytest.mark.parametrize("text", [
    "TOKEN_ADDRESS=0x" + "52908400098527886E0F7030069857D2E4169EE7", "SECRET_MANAGER_PROJECT=billing-prod-482913",
    "MAX_TOKENS_MODEL=claude-haiku-4-5-20251001", "TOKEN=gho_" + "16C7e42F292c6912E7710c838347Ae178B4a",
])
def test_more_that_is_no_secret(repo, text):
    repo.write(".env", text + "\n")
    assert not held(repo, "git add .")


def test_renormalize_takes_in_no_new_file(repo):
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert not held(repo, "git add --renormalize .")


def test_the_look_writes_nothing_in_the_repository(repo):
    repo.write("app.py", "a\n")
    repo.commit("app.py")
    os.utime(repo.path / "app.py", (1, 1))  # touched, not changed: `git diff` would write the index anew
    before = (repo.path / ".git" / "index").read_bytes()
    said(repo, "git add -A && git commit -am x")
    assert (repo.path / ".git" / "index").read_bytes() == before


# ── the look itself ─────────────────────────────────────────────────────────

def test_a_look_that_fails_or_runs_late_changes_nothing(repo, monkeypatch):
    repo.write("app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    monkeypatch.setattr(commit_secrets, "SECONDS", 0.0)
    assert said(repo, "git add .") == {}
    monkeypatch.setattr(commit_secrets, "SECONDS", 60.0)
    monkeypatch.setattr(commit_secrets, "_look", lambda *a: 1 / 0)
    assert said(repo, "git add .") == {}


def test_git_is_stopped_when_its_time_is_over(repo):
    git = commit_secrets._Git(commit_secrets.undo._git_exe(str(repo.path)), str(repo.path), time.monotonic() + 1.0)
    start = time.monotonic()
    git("-c", "alias.wait=!sleep 20", "wait")
    assert time.monotonic() - start < 15


def test_no_look_without_add_or_commit(repo, monkeypatch):
    monkeypatch.setattr(commit_secrets, "reason", lambda *a: pytest.fail("looked"))
    for command in ("git status", "ls", "git push", "git log", "echo git commit"):
        said(repo, command)


@pytest.mark.skipif(os.name != "nt", reason="PowerShell's reader is there on Windows only")
@pytest.mark.parametrize("command", [
    "git add .", "git add -A; git commit -m 'x'", "Set-Location src; git add app.py", "git add src\\app.py",
    "git commit -m @'\nchange src/app.py\n'@ ; git add .", "cd src; git add .; cd ..", "Push-Location src; Pop-Location; git add .",
])
def test_powershell(repo, command):
    repo.write("src/app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert held(repo, command, tool="PowerShell")


@pytest.mark.skipif(os.name != "nt", reason="PowerShell's reader is there on Windows only")
@pytest.mark.parametrize("command", ["cd docs; git add .; cd ..", "Remove-Item -Recurse src; git add .",
                                     "'src/' >> .gitignore; git add .", "Set-Location $d; git add ."])
def test_powershell_let_through(repo, command):
    repo.write("docs/a.txt", "x\n")
    repo.write("src/app.py", f"KEY = '{KEYS['GitHub']()}'\n")
    assert not held(repo, command, tool="PowerShell")


def test_the_reason_in_korean(repo, monkeypatch):
    for text in (f"KEY = '{KEYS['GitHub']()}'\n", f"JWT_SECRET={rnd(32)}\n"):
        repo.write(".env", text)
        reason = said(repo, "git add .")["permissionDecisionReason"].removeprefix("Boxdawn guard: ")
        assert "git 에 들어갑니다" in messages_ko.translate(reason) and "`.env`" in messages_ko.translate(reason)


def test_the_record_holds_no_path_and_no_key(repo, monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "true")
    key = KEYS["GitHub"]()
    repo.write("odd_name.py", f"KEY = '{key}'\n")
    assert held(repo, "git add odd_name.py")
    kept = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "data").rglob("*") if p.is_file())
    assert key not in kept and "odd_name" not in kept
    assert json.dumps("secret.commit") in kept
