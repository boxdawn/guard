"""Where the rule files are and how each is found: read, not there, or broken. An org file that
is named and missing is broken, not absent: taking it away must show. A named file is read as well
as the one in the fixed place, and the environment cannot move the fixed place."""
from __future__ import annotations

import os

import pytest

from boxdawn_guard import policy_files
from boxdawn_guard.policy_files import BROKEN, NONE, READ, found, org_paths, person_path, read

GOOD = '{"v": 1, "mcp": {"unlisted": "ask"}}'


def test_where_the_orgs_file_is_on_each_system(monkeypatch):
    monkeypatch.setattr(policy_files, "_program_files", lambda: r"C:\Program Files")
    assert org_paths({}, platform="win32") == [(os.path.join(r"C:\Program Files", "Boxdawn", "guard", "policy.json"), False)]
    assert org_paths({}, platform="darwin") == [("/Library/Application Support/Boxdawn/guard/policy.json", False)]
    assert org_paths({}, platform="linux") == [("/etc/boxdawn-guard/policy.json", False)]
    monkeypatch.setattr(policy_files, "_program_files", lambda: None)
    assert org_paths({}, platform="win32") == []


def test_the_environment_does_not_move_the_fixed_place(monkeypatch):
    monkeypatch.setattr(policy_files, "_program_files", lambda: r"C:\Program Files")
    moved = {"ProgramFiles": r"C:\Users\me\x", "ProgramW6432": r"C:\Users\me\x", "ProgramData": r"C:\Users\me\x"}
    assert org_paths(moved, platform="win32") == org_paths({}, platform="win32")


@pytest.mark.skipif(os.name != "nt", reason="the registry is Windows'")
def test_the_program_files_folder_is_read_from_windows_itself(monkeypatch):
    monkeypatch.setenv("ProgramFiles", r"C:\Users\me\x")
    monkeypatch.setenv("ProgramW6432", r"C:\Users\me\x")
    root = policy_files._program_files()
    assert root and os.path.isdir(root) and "me" not in root


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_a_named_file_is_read_as_well_as_the_fixed_place_never_in_its_stead(platform):
    paths = org_paths({policy_files.ORG_ENV: " /opt/org/rules.json "}, platform=platform)
    assert paths == org_paths({}, platform=platform) + [("/opt/org/rules.json", True)]
    assert org_paths({policy_files.ORG_ENV: "  "}, platform=platform) == org_paths({}, platform=platform)


def test_the_persons_file_is_in_their_home():
    assert person_path("/home/me") == os.path.join("/home/me", ".boxdawn-guard", "policy.json")
    assert person_path("") is None


def test_a_file_that_is_there_is_read(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(GOOD, encoding="utf-8")
    rules = read(str(p), "org")
    assert (rules.whose, rules.state) == ("org", READ)
    assert rules.policy.mcp.unlisted == "ask"


def test_a_file_saved_by_notepad_with_its_mark_before_the_text_is_read(tmp_path):
    p = tmp_path / "policy.json"
    p.write_bytes(b"\xef\xbb\xbf" + GOOD.encode())
    assert read(str(p), "person").state == READ


def test_no_file_in_the_fixed_place_is_a_machine_with_no_org_rules(tmp_path):
    assert read(str(tmp_path / "policy.json"), "org").state == NONE
    assert read(None, "org").state == NONE
    assert read(str(tmp_path / "no" / "such" / "folder" / "policy.json"), "person").state == NONE


def test_a_named_file_that_is_not_there_is_broken(tmp_path):
    rules = read(str(tmp_path / "policy.json"), "org", named=True)
    assert rules.state == BROKEN and rules.policy is None and rules.why


@pytest.mark.parametrize("content", [b"", b"not json", b'{"v": 2}', b'{"v": 1, "mcp": {"rules": [{"server": "x", "level": "allow"}]}}',
                                     b"\xff\xfe\x00", b'{"v": 1, "web": {"known": ["' + b"a" * 600_000 + b'"]}}'])
def test_a_file_that_is_not_readable_as_rules_is_broken_named_or_not(tmp_path, content):
    p = tmp_path / "policy.json"
    p.write_bytes(content)
    for named in (False, True):
        rules = read(str(p), "org", named=named)
        assert rules.state == BROKEN and rules.policy is None and rules.why


def test_a_folder_where_the_file_should_be_is_broken(tmp_path):
    (tmp_path / "policy.json").mkdir()
    assert read(str(tmp_path / "policy.json"), "org").state == BROKEN


def _files(tmp_path, monkeypatch):
    root = tmp_path / "pf"
    (root / "Boxdawn" / "guard").mkdir(parents=True)
    fixed = root / "Boxdawn" / "guard" / "policy.json"
    fixed.write_text('{"v": 1, "mcp": {"unlisted": "deny"}}', encoding="utf-8")
    monkeypatch.setattr(policy_files, "_program_files", lambda: str(root))
    home = tmp_path / "home"
    (home / ".boxdawn-guard").mkdir(parents=True)
    (home / ".boxdawn-guard" / "policy.json").write_text(GOOD, encoding="utf-8")
    return fixed, home


def test_every_file_is_found_each_by_itself(tmp_path, monkeypatch):
    fixed, home = _files(tmp_path, monkeypatch)
    org, person = found({}, str(home), platform="win32")
    assert (org.whose, org.state, org.policy.mcp.unlisted) == ("org", READ, "deny")
    assert (person.whose, person.state, person.policy.mcp.unlisted) == ("person", READ, "ask")


def test_naming_a_file_of_no_rules_does_not_take_the_orgs_rules_away(tmp_path, monkeypatch):
    fixed, home = _files(tmp_path, monkeypatch)
    empty = tmp_path / "empty.json"
    empty.write_text('{"v": 1}', encoding="utf-8")
    org, named, person = found({policy_files.ORG_ENV: str(empty)}, str(home), platform="win32")
    assert (org.state, org.policy.mcp.unlisted) == (READ, "deny")
    assert named.state == READ and named.policy.mcp.unlisted is None
    empty.unlink()
    org, named, person = found({policy_files.ORG_ENV: str(empty)}, str(home), platform="win32")
    assert org.state == READ and named.state == BROKEN and person.state == READ   # taking the named file away shows
