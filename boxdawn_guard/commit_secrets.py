"""A real key about to go into git: what `git add` and `git commit` on this line would take in is read
for keys whose form says what they are (the issuer's prefix and length), and a secret file that is
new to git (`secret_files.is_secret`) also for `NAME=value` lines that hold a real-looking value.

Only what is new counts: lines a diff adds, and files git does not have yet. Only what is sure is
said: an example key, a placeholder, an encrypted value, a throwaway key among tests or a value git
has already is left alone, and so is a file the same line changes first (`_taken_out`), as it is read
before the line runs. When git is slow, or a diff is larger than is read here, what was not read is
not judged.

Never the value: a reason names the file and whose key it is."""
from __future__ import annotations

import contextlib
import fnmatch
import glob
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
from typing import Iterator, NamedTuple, Optional

from boxdawn_guard import secret_files, undo

SECONDS = 2.0             # for all of it, git included
_DIFF_MOST = 8_000_000    # bytes of one diff
_FILE_MOST = 1_000_000    # bytes of one new file
_FILES_MOST = 3000        # new files looked into
_ASKS_MOST = 8            # `git add` and `git commit` of one line
_PATHS_MOST = 20_000      # characters of paths handed to git

# Whose key it is: (what its text always holds, looked for first as that is fast; its form).
_FORMATS = {
    "Anthropic": (("sk-ant-",), r"sk-ant-[a-z]{3,5}\d{2}-[\w-]{60,}"),
    "OpenAI": (("sk-",), r"sk-(?:proj|svcacct|admin)-[\w-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    "GitHub": (("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
               r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"),
    "GitLab": (("glpat-",), r"glpat-[\w-]{20,}"),
    "AWS": (("AKIA", "ASIA"), r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z0-9])"),
    "Slack": (("xox", "hooks.slack.com/"),
              r"xox[abprs]-\d{9,}-[\w-]{20,}|hooks\.slack\.com/services/T\w{8,}/B\w{8,}/\w{20,}"),
    "Stripe live": (("k_live_",), r"[sr]k_live_[A-Za-z0-9]{20,}"),
    "npm": (("npm_",), r"(?<!\w)npm_[A-Za-z0-9]{36}(?!\w)"),
    "PyPI": (("pypi-AgE",), r"pypi-AgEIcHlwaS5vcmc[\w-]{50,}"),
    "Hugging Face": (("hf_",), r"(?<!\w)hf_[A-Za-z]{34}(?!\w)"),
    "SendGrid": (("SG.",), r"SG\.[\w-]{22}\.[\w-]{43}"),
    "Supabase": (("sbp_", "sb_secret_"), r"sbp_[0-9a-f]{40}|sb_secret_[\w-]{30,}"),
    "Telegram": ((":AA",), r"(?<!\d)\d{8,10}:AA[\w-]{33}(?!\w)"),
    # Also as a JSON string holds it (a Google service account's `private_key`): `\n` written out.
    "private": (("PRIVATE KEY-----",), r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?:\\?\\n|\\?\\r|\s)+"
               r"[A-Za-z0-9+/=]{40,}(?:\\?\\n|\\?\\r|\s)+(?:[A-Za-z0-9+/=]{40,}|-----END)"),
}
_EACH = {k: (marks, re.compile(form)) for k, (marks, form) in _FORMATS.items()}
_MADE_UP = re.compile(r"(?i)example|xxxx|your|fake|dummy|test|sample|placeholder|1234567|abcdef|0{6}|redacted"
                      r"|16C7e42F|N7UND0Ugj")  # the token in GitHub's docs; the key every local Supabase has
# Where a private key made for a test is kept in git on purpose.
_TEST_PLACE = re.compile(r"(?i)(?:^|/)(?:tests?|testing|specs?|fixtures?|testdata|examples?|samples?|mocks?|e2e"
                         r"|__\w+__)/|localhost|snakeoil|(?:^|[/._-])(?:tests?|specs?|example|dummy|fake|sample)[._-]")

# In a secret file: a name that says its value is secret, and a value that looks like one.
_SETS = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?(?://\S*?:)?([A-Za-z_][\w.-]*)[ \t]*=[ \t]*(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s#]+)")
_SECRET_NAME = re.compile(r"(?i)secret|token|passw|passphrase|private|credential|api_?key|access_?key|auth_?key"
                          r"|encryption|signing|service_?role|_key$")
_OPEN_NAME = re.compile(r"(?i)public|publishable|anon|_id$|_url$|_path$|_file$|expir|ttl|_name$|address|project"
                        r"|model|region|version|host|bucket|issuer|audience|header|max_|algo")
_VALUE = re.compile(r"[\w+/=.~!@#%^&*:-]{16,}")
_NOT_A_VALUE = re.compile(r"(?i)^(?:encrypted:|https?:|op:|vault:|arn:|\.{0,2}/|[a-z]:/|pk_|0x[0-9a-f]{40}$)"
                          r"|change|replace|secret|passw|local|dev|todo")
_LOGIN_URL = re.compile(r"\w://[^\s:/@'\"]*:([^\s@/'\"]{8,})@[\w-]+\.[\w.-]+")


def _made_up(key: str) -> bool:
    body = re.split(r"[-_.:/]", key, maxsplit=1)[-1]
    return _MADE_UP.search(key) is not None or len(set(body)) < 12


def _keys(path: str, text: str) -> Iterator[tuple[str, str]]:
    """Each real-looking key in a file's text: whose it is, and the key."""
    for whose, (marks, form) in _EACH.items():
        if not any(mark in text for mark in marks) or whose == "private" and _TEST_PLACE.search(path):
            continue
        for m in form.finditer(text):
            if whose == "private":
                yield whose, max(re.findall(r"[A-Za-z0-9+/=]{40,}", m[0]), key=len)  # one line of it
            elif not _made_up(m[0]):
                yield whose, m[0]


def _value(text: str) -> Optional[str]:
    """The first real-looking value a secret file's text sets a secret to."""
    for name, value in _SETS.findall(text):
        value = value.strip("\"'")
        if _SECRET_NAME.search(name) and not _OPEN_NAME.search(name) and _VALUE.fullmatch(value) \
                and not _NOT_A_VALUE.search(value) and not _MADE_UP.search(value) and len(set(value)) >= 10 \
                and re.search(r"[A-Za-z]", value) and re.search(r"\d", value):
            return value
    return next((p for p in _LOGIN_URL.findall(text)
                 if not _MADE_UP.search(p) and not _NOT_A_VALUE.search(p) and "$" not in p and len(set(p)) >= 7), None)


def _secret(path: str, text: str, new: bool) -> Optional[tuple[Optional[str], str]]:
    """(whose key, or None for a value in a secret file, the key or value) of the first in a file's text."""
    key = next(_keys(path, text), None)
    if key is None and new and secret_files.is_secret(path) and (value := _value(text)):
        return None, value
    return key


# ── what the line takes in ──────────────────────────────────────────────────

_COMMIT_VALUES = ("--message", "--file", "--author", "--date", "--reuse-message", "--reedit-message", "--fixup",
                  "--squash", "--template", "--cleanup", "--trailer")


class _Takes(NamedTuple):
    """What one `git add` or `git commit` takes in."""
    staged: bool        # what is in the index
    changed: bool       # changes on disk to files git has
    new: bool           # files git does not have
    paths: list         # only under these; none: everywhere
    forced: bool = False  # ignored files too


def _takes_in(sub: str, words: tuple) -> Optional[_Takes]:
    """None when it takes nothing in, or that is not known."""
    paths, letters, longs, i = [], set(), set(), 0
    while i < len(words):
        w = words[i]
        i += 1
        if w is None:
            return None
        if w == "--":
            paths += words[i:]
            break
        if w.startswith("--"):
            name, eq, _ = w.partition("=")
            longs.add(name)
            i += 1 if sub == "commit" and not eq and name in _COMMIT_VALUES else 0
        elif w.startswith("-") and len(w) > 1:
            for at, letter in enumerate(w[1:], 1):
                letters.add(letter)
                if sub == "commit" and letter in "mFCctSu":
                    i += 1 if letter in "mFCct" and at == len(w) - 1 else 0
                    break  # what follows in the word is its value
        else:
            paths.append(w)
    if None in paths or longs & {"--dry-run", "--pathspec-from-file", "--patch", "--interactive", "--help",
                                 "--intent-to-add", "--refresh"} or letters & set("p" if sub == "commit" else "npiNe"):
        return None
    if sub == "commit":
        return _Takes(not paths or "i" in letters or "--include" in longs,
                      bool(paths) or "a" in letters or "--all" in longs, False, paths)
    tracked_only = "u" in letters or bool(longs & {"--update", "--renormalize"})
    if not paths and not (tracked_only or "A" in letters or "--all" in longs):
        return None
    return _Takes(False, True, not tracked_only, paths, "f" in letters or "--force" in longs)


def _pathspecs(folder: str, paths: list) -> Optional[list[str]]:
    """The paths as git is to take them; None when they name nothing here. A pattern is what the
    shell makes of it: `git add *` leaves `.env` out."""
    out: list[str] = []
    for p in paths:
        if p.startswith(":"):
            out.append(p)  # git's own: `:/`, `:!docs`
            continue
        if os.path.isabs(p):
            try:
                p = os.path.relpath(p, folder)
            except ValueError:  # another drive
                continue
        if not re.search(r"[*?\[]", p) or os.path.lexists(os.path.join(folder, p)):
            out.append(":(literal)" + p.replace("\\", "/") if os.name == "nt" else ":(literal)" + p)
        else:
            out += [":(literal)" + os.path.relpath(g, folder).replace(os.sep, "/")
                    for g in glob.iglob(os.path.join(glob.escape(folder), p))]
    return out if out and sum(map(len, out)) < _PATHS_MOST else None


class _Git:
    def __init__(self, exe: str, folder: str, deadline: float) -> None:
        self.exe, self.deadline = exe, deadline
        self.front = ["-C", folder]

    def __call__(self, *args: str, given: str = "", most: int = _DIFF_MOST) -> str:
        """What git prints, up to `most` bytes and the time there is. Read by a thread: a program git
        started (a filter) can hold the output open after git itself is stopped."""
        left = self.deadline - time.monotonic()
        if left <= 0:
            return ""
        run = subprocess.Popen([self.exe, "--no-optional-locks", "-c", "core.fsmonitor=false", "-c",
                                "core.quotePath=false", "-c", "diff.autoRefreshIndex=false", *self.front, *args],
                               stdin=subprocess.PIPE if given else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        parts: list[bytes] = []

        def read() -> None:
            size = 0
            while size < most and (part := os.read(run.stdout.fileno(), 1 << 16)):
                parts.append(part)
                size += len(part)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        if given:
            try:
                run.stdin.write(given.encode("utf-8"))
                run.stdin.close()
            except OSError:
                pass  # git ended first
        reader.join(left)
        run.kill()
        run.wait()
        if not reader.is_alive():
            run.stdout.close()
        return b"".join(parts).decode("utf-8", "replace")

    def has(self, value: str, top: str) -> bool:
        """The value is in git already: in the last commit, or in what a merge, a cherry-pick, a rebase
        or a `reset --soft` puts back in."""
        named = ["HEAD", "ORIG_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD"]
        try:  # `merge --squash` leaves only a message naming the commits, newest first
            with open(os.path.join(top, ".git", "SQUASH_MSG"), encoding="utf-8", errors="replace") as f:
                named += re.findall(r"(?m)^commit ([0-9a-f]{40,64})$", f.read(20_000))[:1]
        except OSError:
            pass
        commits = [line.split()[0] for line in self("cat-file", "--batch-check", given="\n".join(named) + "\n").splitlines()
                   if " commit " in line]
        return bool(commits) and bool(self("grep", "-l", "-F", "-f", "-", *dict.fromkeys(commits), "--", ":/",
                                           given=value + "\n"))


def _diff(text: str) -> Iterator[tuple[str, bool, str]]:
    """Each file of a diff: its path, whether git did not have it, the lines added."""
    path, new, added, plus, minus = None, False, [], 0, 0
    for line in text.split("\n"):
        if minus and line.startswith("-"):
            minus -= 1
        elif plus and line.startswith("+"):
            added.append(line[1:])
            plus -= 1
        elif line.startswith("diff --git "):
            if path:
                yield path, new, "\n".join(added) + "\n"
            path, new, added, plus, minus = None, False, [], 0, 0
        elif line == "--- /dev/null":
            new = True
        elif line.startswith("+++ "):
            path = line[4:].rstrip("\t\r").strip('"')
            path = path[2:] if path.startswith("b/") else None
        elif (m := re.match(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)):
            minus, plus = int(m[1] or 1), int(m[2] or 1)
    if path:
        yield path, new, "\n".join(added) + "\n"


def _new_file(path: str) -> str:
    """The text of a file git does not have; "" for a link, a large file or one that is no text."""
    try:
        there = os.lstat(path)
        if not stat.S_ISREG(there.st_mode) or there.st_size > _FILE_MOST:
            return ""
        with open(path, "rb") as f:
            raw = f.read(8000)
            wide = raw[:2] in (b"\xff\xfe", b"\xfe\xff")  # `… > .env` in Windows PowerShell
            if b"\0" in raw and not wide:
                return ""
            raw += f.read(_FILE_MOST)
    except (OSError, ValueError):
        return ""
    return raw.decode("utf-16" if wide else "utf-8", "replace")


class _Found(NamedTuple):
    path: str               # from the top of the repository
    whose: Optional[str]    # None: a value in a secret file
    value: str
    where: str              # "staged", "changed" or "new"


def _look(git: _Git, takes: _Takes, folder: str, top: str) -> Iterator[_Found]:
    """Each file with a real-looking secret that is taken in."""
    specs = _pathspecs(folder, takes.paths) if takes.paths else []
    if specs is None:
        return
    shape = ("--no-ext-diff", "--no-textconv", "--no-color", "-U0", "-M", "-O/dev/null", "--src-prefix=a/",
             "--dst-prefix=b/")
    # `git commit <path>` takes the file as it is on disk, whatever is staged of it.
    against = ("HEAD",) if takes.paths and not takes.new else ()
    for on, where, more in ((takes.staged, "staged", ("--cached",)), (takes.changed, "changed", against)):
        for path, is_new, added in _diff(git("diff", *more, *shape, "--", *specs)) if on else ():
            if time.monotonic() > git.deadline:
                return
            if (secret := _secret(path, added, is_new)):
                yield _Found(path, *secret, where)
    if not takes.new:
        return
    names = [n for n in git("ls-files", "--others", "--full-name", "-z",
                            *(() if takes.forced else ("--exclude-standard",)), "--",
                            *(specs or [":/"])).split("\0")[:-1] if not n.endswith("/")]
    for name in sorted(names, key=lambda n: not secret_files.is_secret(n))[:_FILES_MOST]:
        if time.monotonic() > git.deadline:
            return
        secret = _secret(name, _new_file(os.path.join(top, name)), True)
        if secret and git("check-attr", "-z", "filter", "--", os.path.join(top, name)).split("\0")[2:3] in (
                ["unspecified"], ["unset"]):
            yield _Found(name, *secret, "new")  # with a filter (git-crypt) git takes in something else than the file


# ── what the line does to a file before it goes in ──────────────────────────

# Commands that leave files and the index as they are, when nothing is written to a file.
_ONLY_LOOKS = re.compile(r"(?i)[\s(]*(?:git(?:\.exe)?\s+(?:diff|status|log|show|ls-files|fetch|branch)"
                         r"|cat|ls|head|tail|grep|rg|wc|pwd|cd|echo)\b[^<>]*")
_NO_FILE = re.compile(r"(?i)[\d*]?>{1,2}\s*(?:/dev/null|\$null|nul\b|&\d)")
# Commands that take away what they are given, folders whole.
_REMOVES = re.compile(r"(?i)[\s(]*(?:sudo\s+)?(?:rm|mv|del|erase|rmdir|rd|ri|mi|remove-item|move-item)\s")
_GITS = re.compile(r"(?i)[\s(]*git(?:\.exe)?\s+(reset|restore|rm|mv|stash|clean|checkout)\b(.*)", re.S)
_IGNORES = re.compile(r"\.gitignore|info[/\\]exclude")
_SHELL_FIRST = re.compile(r"(?i)[\s(]*\S*?(?:sh|cmd|powershell|pwsh)(?:\.exe)?[\"']?\s")


def _names(text: str, path: str, whole: bool) -> bool:
    """A word of the text names the file (or matches it as a pattern); with `whole`, or a folder it is in."""
    path = path.lower()
    named = [path]
    while whole and "/" in named[-1]:
        named.append(named[-1].rsplit("/", 1)[0])
    text = text.lower()
    # `\n` is a line's end in `printf '.env\n'` and part of a path in `src\new.py`: both are read
    for word in {w for t in (text.replace("\\", "/"), text.replace("\\n", " ")) for w in re.split(r"[\s\"'`=<>(){},;]+", t)}:
        word = re.sub(r"^(?:\.{1,2}/)+|/+$", "", word)
        if not word or word.startswith("-"):
            continue
        if word in (".", "*", ".."):
            if whole:
                return True
        elif any(n == word or n.endswith("/" + word) or word.endswith("/" + n) for n in named):
            return True
        elif re.search(r"[*?\[]", word) and (fnmatch.fnmatchcase(path, word) or
                                            fnmatch.fnmatchcase(os.path.basename(path), os.path.basename(word))):
            return True
    return False


def _part_takes_out(part: str, found: _Found, sub: str) -> bool:
    """One command of the line, run before the `git add` or `git commit` (`sub`), may take the secret out."""
    m = _GITS.fullmatch(part)
    if m is None:
        return _ONLY_LOOKS.fullmatch(part) is None and _names(part, found.path, _REMOVES.match(part) is not None)
    verb, rest = m[1].lower(), m[2]
    if verb == "clean":
        return found.where == "new"
    if verb == "stash":
        return re.match(r"\s*(?:list|show|pop|apply|drop|branch|clear)\b", rest) is None and found.where != "new"
    if sub == "add" and (verb == "reset" and "--hard" not in rest or re.search(r"--(?:cached|staged)\b", rest)):
        return False  # taken out of the index, and put in again by this
    if verb == "reset" and not re.search(r"(?<!\S)(?!HEAD|--?\w)\S", rest):
        return "--soft" not in rest and found.where != "new"  # everything
    return _names(rest, found.path, True)


def _taken_out(command: str, commits: tuple, n: int, found: _Found) -> bool:
    """The line may take the secret out before its `n`th `git add` or `git commit` does its part:
    `git rm --cached .env && …`, `echo .env >> .gitignore && …`, `sed -i … app.py && git add app.py`;
    or between a `git add` and the commit."""
    _, sub, _, (start, end) = commits[n]
    if _SHELL_FIRST.match(command[start:end]):  # inside `bash -c '…'`: where in it is not known
        before, after = command, ""
    else:
        before, at = "", 0
        for _, _, _, (s, e) in commits[:n]:
            before, at = before + command[at:max(at, s)] + "\n", max(at, e)
        before += command[at:max(at, start)]
        stop = next((s for _, later, _, (s, _) in commits[n + 1:] if later == "commit"), len(command))
        after = command[end:stop] if sub == "add" else ""
    before, after = _NO_FILE.sub(" ", before), _NO_FILE.sub(" ", after)

    def parts(text: str) -> list[str]:
        return [p for p in re.split(r"[;&|\r\n]+", text) if p.strip()]

    if found.where == "new" and _IGNORES.search(before):
        written = [before] if "<<" in before or "@'" in before else [p for p in parts(before) if _IGNORES.search(p)]
        if any(_names(p, found.path, True) for p in written):
            return True
    if any(_part_takes_out(p, found, sub) for p in parts(before) if not _IGNORES.search(p)):
        return True
    added = found._replace(where="staged")
    return any(_GITS.fullmatch(p) and _part_takes_out(p, added, "commit") for p in parts(after))


def _cleaned(commits: tuple, n: int, takes: _Takes, found: _Found, top: str) -> bool:
    """What is staged holds the secret, the file on disk no longer does, and this line takes in the file."""
    if found.where != "staged":
        return False
    again = takes.changed
    for _, sub, words, _ in commits[:n]:
        earlier = _takes_in(sub, words) if sub == "add" else None
        again = again or earlier is not None and (
            not earlier.paths or any(_names(p, found.path, True) for p in earlier.paths))
    return again and found.value not in _new_file(os.path.join(top, found.path))


def reason(commits: tuple, command: str, until: Optional[float] = None) -> Optional[str]:
    """Why this line is refused, or None. `commits`: `Verdict.commits`. `until`: when the hook's own
    time ends (`time.monotonic`)."""
    deadline = time.monotonic() + SECONDS
    deadline = deadline if until is None else min(deadline, until)
    with tempfile.TemporaryDirectory(prefix="bdxguard-", ignore_cleanup_errors=True) if re.search(
            r"\bgit\b[^;&|\n]*\sinit\b", command) else contextlib.nullcontext() as spare:
        for n, (folder, sub, words, _) in enumerate(commits[:_ASKS_MOST]):
            takes = _takes_in(sub, words)
            exe = undo._git_exe(folder) if takes and os.path.isdir(folder) else None
            if not exe:
                continue
            git = _Git(exe, folder, deadline)
            top = git("rev-parse", "--show-toplevel").strip()
            if not top and spare and sub == "add":  # `git init && git add .`: listed as from an empty repository
                git("init", "-q", "--bare", spare)
                git.front += [f"--git-dir={spare}", f"--work-tree={folder}"]
                top = folder
            for found in _look(git, takes, folder, top) if top else ():
                if _taken_out(command, commits, n, found) or _cleaned(commits, n, takes, found, top) or \
                        git.has(found.value, top):
                    continue
                what = f"a real-looking {found.whose} key" if found.whose else "real-looking secret values"
                shown = found.path.replace("`", "'")
                return (f"`git {sub}` would put {what} into git, from `{shown}`: take it out, or list the file in "
                        "`.gitignore` and `git rm --cached` it if it is staged; if it belongs in git, the person can "
                        "run this in their own terminal")
    return None
