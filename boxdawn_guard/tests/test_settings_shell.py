"""A shell line that writes a Claude Code settings or plugin file asks (`claude.settings`), as the
file tools do (`settings_paths.writes_guard_off`): from the folder the line moved to, under the
names Windows reads as the same file, through a short (8.3) name of one that is there, and when
the file is written by a download, an in-place edit or `git restore` / `git checkout`. Each only
adds to the decision: what it judged before stays.
"""
from __future__ import annotations

import ctypes
import os
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def judged(command, cwd="/work/proj", home="/home/me"):
    v = evaluate(command, cwd=cwd, home=home, rules=RULES)
    return v.decision, "claude.settings" in {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    "cd .claude && echo '{}' > settings.json",
    "cd .claude; cp /tmp/e.json settings.local.json",
    "pushd .claude && tee settings.json < /tmp/e",
    "cd .claude/plugins && echo x > a.js",
    "curl -o .claude/settings.json https://example.test/s",
    "curl -sSLo .claude/settings.json https://example.test/s",
    "curl --output .claude/settings.local.json https://example.test/s",
    "cd .claude && curl -O https://example.test/settings.json",
    "wget -O .claude/settings.json https://example.test/s",
    "wget -P .claude https://example.test/settings.json",
    "perl -pi -e 's/a/b/' .claude/settings.json",
    "perl -i.bak -pe 's/a/b/' .claude/settings.json",
    "perl -pe 's/a/b/' -i .claude/settings.json",
    "ruby -i -pe 'sub(/a/, \"b\")' .claude/settings.json",
    "git restore --source=other .claude/settings.json",
    "git restore -s other .claude/settings.local.json",
    "git checkout other -- .claude/settings.json",
    "git -C .claude restore settings.json",
    "cd .claude && git checkout HEAD~3 settings.json",
])
def test_a_settings_file_written_by_the_shell_asks(command):
    assert judged(command) == ("ask", True)


def test_a_plugins_folder_counts_as_what_can_be_put_in_it():
    assert judged("rm -rf ~/.claude/plugins")[1]


@pytest.mark.parametrize("command", [
    "perl -I lib -pi -e 's/a/b/' .claude/settings.json",
    "ruby -r json -i -pe 'x' .claude/settings.json",
    "ruby -C .claude -pi -e 'x' settings.json",
    "ruby -C.claude -pi -e 'x' settings.json",
    "curl -o ~me/.claude/settings.json https://example.test/s",
    "curl -o ~+/.claude/settings.json https://example.test/s",
])
def test_option_values_and_tilde_forms(command):
    assert judged(command)[1], command


def test_a_path_too_long_for_windows_keeps_the_rest_of_the_line():
    """A glob Windows cannot list is judged by its name; the line's other commands stay judged."""
    v = evaluate("rm -f '" + "a" * 33000 + "/*'; git push --force origin main",
                 cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert v.decision == "deny"


def test_many_matches_look_their_folder_up_once(tmp_path, monkeypatch):
    """What a glob matches is looked up on disk by its folder, once: a script that removes a build
    folder's files is read within its time, and what else it does is judged."""
    import boxdawn_guard.settings_paths as sp
    # What is judged, not how long it takes: on a busy machine the script ran out of the second a line's
    # scripts have (asked about, as one out of time is).
    monkeypatch.setattr("boxdawn_guard.command_guard._SCRIPT_SECONDS", 30.0)
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    for n in range(1200):
        (proj / "build" / f"{n}.o").write_text("")
    (proj / "clean.sh").write_text("rm -f build/*.o\ngit push --force origin main\n")
    looked = []
    real = os.path.realpath
    monkeypatch.setattr(sp.os.path, "realpath", lambda p, *a, **k: looked.append(p) or real(p, *a, **k))
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path).replace("\\", "/")
    assert evaluate("rm -f build/*.o", cwd=cwd, home=home, rules=RULES).decision is None
    assert len(looked) < 20, len(looked)
    v = evaluate("bash clean.sh", cwd=cwd, home=home, rules=RULES)
    assert "git.push_force" in {f.rule for f in v.findings}, v.findings


def test_many_named_paths_that_are_not_there_look_their_folder_up_once(tmp_path, monkeypatch):
    """A path with nothing at it is looked up by its folder, once: a script that removes many build
    folders by name costs a look at each, not a look up of each."""
    import boxdawn_guard.settings_paths as sp
    # What is judged, not how long it takes: on a busy machine the two scripts ran out of the second a line's
    # scripts have, and the second one was asked about unread (WSL, 12-28).
    monkeypatch.setattr("boxdawn_guard.command_guard._SCRIPT_SECONDS", 30.0)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "clean.sh").write_text("".join(f"rm -rf ./build/d{n}\n" for n in range(400)))
    (proj / "late.sh").write_text("git push --force origin main\n")
    looked = []
    real = os.path.realpath
    monkeypatch.setattr(sp.os.path, "realpath", lambda p, *a, **k: looked.append(p) or real(p, *a, **k))
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path / "home").replace("\\", "/")
    assert evaluate("rm -rf " + " ".join(f"build/d{n}" for n in range(400)), cwd=cwd, home=home,
                    rules=RULES).decision is None
    assert len(looked) < 20, len(looked)
    looked.clear()
    v = evaluate("bash clean.sh; bash late.sh", cwd=cwd, home=home, rules=RULES)
    assert "git.push_force" in {f.rule for f in v.findings}, v.findings
    assert len(looked) < 40, len(looked)


def _link_folder(link, target):
    if sys.platform == "win32":
        import _winapi  # a junction: made without Windows' rights to make a link
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target)


def test_a_path_with_nothing_at_it_leads_where_realpath_says(tmp_path):
    """`_realpath` with its folders kept gives what `os.path.realpath` gives, through a linked folder,
    a broken link, folders that are not there, `.` and `..`."""
    import boxdawn_guard.settings_paths as sp
    claude = tmp_path / "real" / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text("{}")
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    _link_folder(proj / "cfg", claude)
    names = ["cfg/settings.json", "cfg/settings.local.json", "cfg/none/settings.json", "build/d1",
             "build/x/y", "cfg", "cfg/", "cfg/.", "cfg/..", "src/../cfg/settings.local.json",
             "gone/../cfg/settings.local.json", "./cfg/./a.json", "settings.json", "src/a", "src"]
    if sys.platform != "win32":
        (proj / "broken").symlink_to(tmp_path / "nowhere")
        (proj / "src" / "s.json").symlink_to(claude / "settings.json")
        names += ["broken", "broken/x", "gone/../src/s.json", "/" + str(proj) + "/cfg/a.json", "//x"]
    real_dirs = {}
    for _ in range(2):  # and again with the folders kept from the first round
        for name in names:
            full = os.path.join(str(proj), name)
            assert sp._realpath(full, real_dirs) == os.path.realpath(full), name
    assert real_dirs


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_a_settings_file_through_a_linked_folder_asks_there_or_not(tmp_path, name):
    """Through a linked folder, whether the file is there (looked up whole) or not (by its folder)."""
    claude = tmp_path / "real" / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text("{}")
    proj = tmp_path / "proj"
    proj.mkdir()
    _link_folder(proj / "cfg", claude)
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path / "home").replace("\\", "/")
    for command in (f"rm -f cfg/{name}", f"rm -rf ./build/d1; cp a.json ./cfg/{name}"):
        assert judged(command, cwd=cwd, home=home)[1], command  # (on Windows the folder is outside: denied)


def _device_tree(tmp_path):
    """A project with `cfg` linked to a `.claude` folder, `fac` to a `.factory` one and `gem` to a
    `.gemini` one, nothing in them yet; its folder, the home folder, and the project written with each
    device prefix."""
    (tmp_path / "real" / ".claude" / "plugins").mkdir(parents=True)
    (tmp_path / "real" / ".factory").mkdir()
    (tmp_path / "real" / ".gemini").mkdir()
    proj = tmp_path / "proj"
    proj.mkdir()
    _link_folder(proj / "cfg", tmp_path / "real" / ".claude")
    _link_folder(proj / "fac", tmp_path / "real" / ".factory")
    _link_folder(proj / "gem", tmp_path / "real" / ".gemini")
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path / "home").replace("\\", "/")
    return cwd, home, {"//?/": "//?/" + cwd + "/", "//./": "//./" + cwd + "/",
                       "\\\\?\\": "\\\\?\\" + str(proj) + "\\"}


@pytest.mark.skipif(sys.platform != "win32", reason="a device prefix (`//?/C:/…`) is Windows'")
@pytest.mark.parametrize("prefix", ["//?/", "//./", "\\\\?\\"])
def test_a_device_prefix_is_read_as_the_path_it_names(tmp_path, monkeypatch, prefix):
    """The `?` of a device prefix in front of a drive is no glob: a settings file not there yet,
    through a linked folder, asks; an OpenCode config, by its name."""
    cwd, home, at = _device_tree(tmp_path)
    at = at[prefix]
    sep = "\\" if prefix.startswith("\\") else "/"

    def rules(command):
        return {f.rule for f in evaluate(command, cwd=cwd, home=home, rules=RULES).findings}
    assert "claude.settings" in rules(f"cp a.json '{at}cfg{sep}settings.local.json'")
    assert "claude.settings" in rules(f"echo x > '{at}cfg{sep}settings.json'")
    assert "claude.settings" in rules(f"cp -r p '{at}cfg{sep}plugins{sep}new'")
    assert "droid.settings" in rules(f"cp a.json '{at}fac{sep}hooks.json'")
    assert not rules(f"cp a.json '{at}notes.json'") & {"claude.settings", "droid.settings"}
    assert not rules(f"rm -f '{at}cfg{sep}*.txt'") & {"claude.settings", "droid.settings"}
    monkeypatch.setenv("BDX_GUARD_HOST", "opencode")
    assert "opencode.settings" in rules(f"cp a.json '{at}opencode.json'")
    assert "opencode.settings" not in rules(f"cp a.json '{at}notes.json'")
    monkeypatch.setenv("BDX_GUARD_HOST", "gemini")
    assert "gemini.settings" in rules(f"cp a.json '{at}gem{sep}settings.json'")
    assert "gemini.settings" not in rules(f"cp a.json '{at}gem{sep}notes.json'")


@pytest.mark.skipif(sys.platform != "win32", reason="a device prefix (`//?/C:/…`) is Windows'")
@pytest.mark.parametrize("host, check", [("", "changes_guard_off"), ("", "changes_droid_off"),
                                         ("opencode", "writes_opencode_off"), ("gemini", "changes_gemini_off")])
def test_a_device_path_is_looked_up_once_whatever_folders_the_line_moves_to(tmp_path, monkeypatch, host, check):
    """Whole from its drive, it is the same file from each folder the line may be in."""
    from boxdawn_guard import command_guard
    cwd, home, at = _device_tree(tmp_path)
    monkeypatch.setenv("BDX_GUARD_HOST", host)
    read, real = [], getattr(command_guard, check)
    monkeypatch.setattr(command_guard, check, lambda p, **k: read.append(p) or real(p, **k))

    def reads(moves):
        read.clear()
        evaluate("".join(f"cd d{n}\n" for n in range(moves)) + f"curl -so '{at['//?/']}notes.js' https://example.test/x",
                 cwd=cwd, home=home, rules=RULES)
        return sum("notes.js" in p for p in read)
    assert reads(0) == reads(12) > 0


def test_opencodes_check_looks_each_path_up_once_whatever_folders_the_line_moves_to(tmp_path, monkeypatch):
    """Where a path whole from its drive leads, and where OpenCode's own folders lead, are looked up
    on disk once on the line, however many folders it may be in: what the OpenCode check looks up
    more than the line's other checks does not grow with the `cd`s."""
    import boxdawn_guard.settings_paths as sp
    proj = tmp_path / "proj"
    proj.mkdir()
    looked, real = [], sp.os.path.realpath
    monkeypatch.setattr(sp.os.path, "realpath", lambda p, *a, **k: looked.append(p) or real(p, *a, **k))

    def lookups(host, moves):
        monkeypatch.setenv("BDX_GUARD_HOST", host)
        looked.clear()
        evaluate("".join(f"cd d{n}\n" for n in range(moves)) + f"curl -so '{proj / 'notes.js'}' https://example.test/x",
                 cwd=str(proj), home=str(tmp_path / "home"), rules=RULES)
        return len(looked)
    more = {moves: lookups("opencode", moves) - lookups("", moves) for moves in (0, 12)}
    assert more[12] == more[0] > 0, more


@pytest.mark.parametrize("host", ["opencode", "copilot", "gemini"])
def test_the_data_folder_is_looked_up_once_whatever_folders_the_line_moves_to(tmp_path, monkeypatch, host):
    """Where this guard's data folder leads is the same from each folder the line may be in."""
    import boxdawn_guard.settings_paths as sp
    proj, data = tmp_path / "proj", tmp_path / "home" / "data"
    proj.mkdir()
    data.mkdir(parents=True)
    monkeypatch.setenv("BDX_GUARD_HOST", host)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    looked, real = [], sp.os.path.realpath
    monkeypatch.setattr(sp.os.path, "realpath", lambda p, *a, **k: looked.append(p) or real(p, *a, **k))

    def lookups(moves):
        looked.clear()
        evaluate("".join(f"cd d{n}\n" for n in range(moves)) + f"curl -so '{proj / 'notes.js'}' https://example.test/x",
                 cwd=str(proj), home=str(tmp_path / "home"), rules=RULES)
        return sum(os.path.normcase(str(p)) == os.path.normcase(str(data)) for p in looked)
    assert lookups(0) == lookups(12) == 1


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_opencodes_check_follows_a_link_from_whatever_folders_the_line_moves_to(tmp_path, monkeypatch):
    (tmp_path / "real" / ".opencode" / "plugin").mkdir(parents=True)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "oc").symlink_to(tmp_path / "real" / ".opencode")
    monkeypatch.setenv("BDX_GUARD_HOST", "opencode")
    for moves in (0, 12):
        v = evaluate("".join(f"cd d{n}\n" for n in range(moves)) + f"cp a.js {proj}/oc/plugin/a.js",
                     cwd=str(proj), home=str(tmp_path / "home"), rules=RULES)
        assert "opencode.settings" in {f.rule for f in v.findings}, (moves, v.findings)


@needs_helper
@pytest.mark.skipif(sys.platform != "win32", reason="a device prefix (`\\\\?\\C:\\…`) is Windows'")
def test_powershell_a_device_prefix_is_read_as_the_path_it_names(tmp_path):
    from boxdawn_guard.powershell_guard import evaluate_powershell
    cwd, home, at = _device_tree(tmp_path)
    back, slash = at["\\\\?\\"], at["//?/"]
    for command in (f"Copy-Item a '{back}cfg\\settings.local.json'", f"Set-Content '{slash}cfg/settings.json' x"):
        v = evaluate_powershell(command, cwd=cwd, home=home, rules=RULES)
        assert "claude.settings" in {f.rule for f in v.findings}, command


@pytest.mark.parametrize("path, only", [
    ("//?/C:/x/.claude/settings.json", True),
    ("\\\\?\\C:\\x\\settings.json", True),
    ("/??/C:/x/settings.json", True),
    ("//?/globalroot/??/C:/x/settings.json", True),
    ("//?/c:/x", True),
    (" //?/c:/x", False),  # a name that starts with a blank
    ("//?/C:x", False),
    ("//?/C:/x/*.json", False),
    ("//?/C:/x/settings.js?n", False),
    ("//?/C:/x/[s]ettings.json", False),
    ("//?/UNC/host/share/settings.json", False),
    ("C:/x/?.json", False),
    ("./?/C:/x", False),
])
def test_the_glob_of_a_device_prefix(path, only):
    from boxdawn_guard.command_guard import _glob_only_in_device_prefix
    assert _glob_only_in_device_prefix(path) is only


@pytest.mark.skipif(sys.platform != "win32", reason="`//host` is a share on Windows only")
@pytest.mark.parametrize("path", ["//host/share/x", "\\\\host\\share\\x", "//?/UNC/host/share/x"])
def test_a_path_on_another_computer_is_not_looked_up(path, monkeypatch):
    import boxdawn_guard.settings_paths as sp

    def refuse(p, *a, **k):
        raise AssertionError(f"looked up {p}")
    monkeypatch.setattr(sp.os.path, "realpath", refuse)
    assert not sp.changes_guard_off(path, cwd="C:/Users/me/proj", home="C:/Users/me", windows=True)
    assert sp._remote(path)
    assert not sp._remote("C:/Users/me/proj/x")


@pytest.mark.skipif(sys.platform == "win32", reason="`//x` is `/x` on Linux and macOS")
def test_a_double_slash_path_is_followed_through_its_links(tmp_path, monkeypatch):
    """`//x` is this computer's `/x` there, so a link in it is followed as in `/x`."""
    (tmp_path / "real" / ".claude").mkdir(parents=True)
    (tmp_path / "real" / ".opencode" / "plugin").mkdir(parents=True)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "cfg").symlink_to(tmp_path / "real" / ".claude")
    (proj / "oc").symlink_to(tmp_path / "real" / ".opencode")
    cwd, home = str(proj), str(tmp_path / "home")
    v = evaluate(f"cp a.json /{proj}/cfg/settings.json", cwd=cwd, home=home, rules=RULES)
    assert "claude.settings" in {f.rule for f in v.findings}, v.findings
    monkeypatch.setenv("BDX_GUARD_HOST", "opencode")
    v = evaluate(f"cp a.js /{proj}/oc/plugin/a.js", cwd=cwd, home=home, rules=RULES)
    assert "opencode.settings" in {f.rule for f in v.findings}, v.findings


@pytest.mark.parametrize("command", [
    "echo x > '.claude/settings.json.'",
    "echo x > '.claude/settings.json '",
    "echo x > '.claude./settings.json'",
])
def test_names_windows_reads_as_the_settings_file(command):
    assert judged(command, cwd="C:/Users/me/proj", home="C:/Users/me") == ("ask", True)


@pytest.mark.parametrize("command", [
    "curl -o out.json https://example.test/s",
    "curl -O https://example.test/settings.json",
    "wget https://example.test/a.tar.gz",
    "perl -pi -e 's/a/b/' src/settings.json",
    "perl -ne 'print if /claude/' .claude/settings.json",
    "git restore src/a.py",
    "git restore --staged .claude/settings.json",
    "git checkout main",
    "git checkout -b feature",
    "cd src && echo x > settings.json",
    "echo x > .vscode/settings.json",
    "cd .claude && cat settings.json",
])
def test_ordinary_work_is_left_alone(command):
    assert judged(command) == (None, False)


def _short(path):
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(path, buf, 1024)
    return buf.value


@pytest.mark.skipif(sys.platform != "win32", reason="short (8.3) names are Windows'")
def test_a_short_name_of_a_settings_file_that_is_there(tmp_path):
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text("{}")
    folder = os.path.basename(_short(str(proj / ".claude")))
    name = os.path.basename(_short(str(proj / ".claude" / "settings.json")))
    if folder == ".claude" or name == "settings.json":
        pytest.skip("this volume makes no short names")
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path).replace("\\", "/")
    for command in (f"echo x > {folder}/settings.json", f"echo x > .claude/{name}",
                    f"cd {folder} && echo x > settings.json"):
        assert judged(command, cwd=cwd, home=home) == ("ask", True), command


@pytest.mark.skipif(sys.platform != "win32", reason="short (8.3) names are Windows'")
def test_a_file_tool_given_a_short_name_of_a_settings_file(tmp_path):
    """Write and Edit look a path up on disk only when a part of it is written as a short name."""
    import json

    from boxdawn_guard.command_guard import evaluate_file_tool
    from boxdawn_guard.settings_paths import ordinary_change
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text("{}")
    short = _short(str(proj / ".claude" / "settings.json")).replace("\\", "/")
    if short.endswith("/settings.json") or "/.claude/" in short:
        pytest.skip("this volume makes no short names")
    cwd = str(proj).replace("\\", "/")
    for path in (short, ".claude/" + short.rsplit("/", 1)[-1], short.rsplit("/", 2)[-2] + "/settings.json"):
        v = evaluate_file_tool("Write", [path], cwd=cwd, home=str(tmp_path), rules=RULES)
        assert v.decision == "ask", path
        payload = {"tool_name": "Write", "tool_input": {"file_path": path}, "cwd": cwd}
        assert not ordinary_change(json.dumps(payload).encode()), path
    v = evaluate_file_tool("Write", ["notes~1.txt"], cwd=cwd, home=str(tmp_path), rules=RULES)
    assert v.decision is None


@needs_helper
@pytest.mark.parametrize("command", [
    "Set-Location .claude; Set-Content settings.json '{}'",
    "cd .claude; Out-File -FilePath settings.json -InputObject x",
    "Set-Content '.claude\\settings.json.' '{}'",
    "Invoke-WebRequest https://example.test/s -OutFile .claude\\settings.json",
    "iwr https://example.test/s -OutF .claude\\settings.json",
    "curl.exe -o .claude\\settings.json https://example.test/s",
])
def test_powershell_writes_a_settings_file(command):
    from boxdawn_guard.powershell_guard import evaluate_powershell
    v = evaluate_powershell(command, cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert (v.decision, "claude.settings" in {f.rule for f in v.findings}) == ("ask", True)


@needs_helper
@pytest.mark.parametrize("command", [
    "Set-Content C:.claude\\settings.json '{}'",
    "Set-Content D:.claude\\settings.json '{}'",
])
def test_powershell_a_drive_and_a_relative_path(command):
    """`C:file` is relative to that drive's own folder: the folder the line is in on the session's
    drive, one known only at run time on another, where the name is read."""
    from boxdawn_guard.powershell_guard import evaluate_powershell
    v = evaluate_powershell(command, cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert "claude.settings" in {f.rule for f in v.findings}, v.findings


@needs_helper
def test_powershell_download_elsewhere_is_left_alone():
    from boxdawn_guard.powershell_guard import evaluate_powershell
    v = evaluate_powershell("Invoke-WebRequest https://example.test/s -OutFile out.json",
                            cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert v.decision is None
