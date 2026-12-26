"""Where the rule files are and how each is found: read, not there, or broken. An org file that
is named and missing is broken, not absent: taking it away must show."""
from __future__ import annotations

import os

import pytest

from boxdawn_guard import policy_files
from boxdawn_guard.policy_files import BROKEN, NONE, READ, found, org_path, person_path, read

GOOD = '{"v": 1, "mcp": {"unlisted": "ask"}}'


def test_where_the_orgs_file_is_on_each_system():
    assert org_path({"ProgramFiles": r"C:\Program Files"}, platform="win32") == (
        os.path.join(r"C:\Program Files", "Boxdawn", "guard", "policy.json"), False)
    # A 32-bit program is told `Program Files (x86)`; the org's file is in the one place.
    both = {"ProgramFiles": r"C:\Program Files (x86)", "ProgramW6432": r"C:\Program Files"}
    assert org_path(both, platform="win32")[0].startswith(r"C:\Program Files" + os.sep + "Boxdawn")
    assert org_path({}, platform="win32") == (None, False)
    assert org_path({}, platform="darwin") == ("/Library/Application Support/Boxdawn/guard/policy.json", False)
    assert org_path({}, platform="linux") == ("/etc/boxdawn-guard/policy.json", False)


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_a_named_file_stands_for_the_fixed_place(platform):
    assert org_path({policy_files.ORG_ENV: " /opt/org/rules.json ", "ProgramFiles": "C:\\x"}, platform=platform) == (
        "/opt/org/rules.json", True)
    assert org_path({policy_files.ORG_ENV: "  "}, platform="linux")[1] is False


def test_the_persons_file_is_in_their_home():
    assert person_path("/home/me") == os.path.join("/home/me", ".boxdawn-guard", "policy.json")
    assert person_path("") is None


def test_a_file_that_is_there_is_read(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(GOOD, encoding="utf-8")
    rules = read(str(p), "org")
    assert (rules.whose, rules.state) == ("org", READ)
    assert rules.policy.mcp.unlisted == "ask"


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


def test_both_files_are_found_each_by_itself(tmp_path):
    org = tmp_path / "org.json"
    org.write_text('{"v": 1, "mcp": {"unlisted": "deny"}}', encoding="utf-8")
    home = tmp_path / "home"
    (home / ".boxdawn-guard").mkdir(parents=True)
    (home / ".boxdawn-guard" / "policy.json").write_text(GOOD, encoding="utf-8")
    o, p = found({policy_files.ORG_ENV: str(org)}, str(home), platform="linux")
    assert (o.whose, o.state, o.policy.mcp.unlisted) == ("org", READ, "deny")
    assert (p.whose, p.state, p.policy.mcp.unlisted) == ("person", READ, "ask")
    org.unlink()
    o, p = found({policy_files.ORG_ENV: str(org)}, str(home), platform="linux")
    assert o.state == BROKEN and p.state == READ    # the org's file taken away shows; the person's still holds
