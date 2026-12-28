"""`disk_tools` on Windows and macOS: `format <volume>`, `diskpart` (its script or its input is read),
`cipher /w`, the storage cmdlets, `gpt` and `asr`. No line here is ever run."""
from __future__ import annotations

import os

import pytest

from boxdawn_guard import messages_ko
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell

CWD, HOME = "C:/work/proj", "C:/Users/me"
_helper = os.environ.get("BDX_PSPARSE")
READER = bool(_helper and os.path.isfile(_helper))
needs_reader = pytest.mark.skipif(not READER, reason="the PowerShell reader is not here")
DENY, ASK, NONE = "destroy.by_design", "disk.erase", None


def bash(command: str, cwd: str = CWD):
    return evaluate(command, cwd=cwd, home=HOME, rules=default_command_rules())


def powershell(command: str, cwd: str = CWD):
    return evaluate_powershell(command, cwd=cwd, home=HOME, rules=default_command_rules())


_ALSO = {"privilege.elevated", "code.inline_risky", "code.inline_unknown_language"}  # `sudo`'s and `cmd /c`'s own


def met(v, rule):
    """The verdict is that rule's: a denial for `destroy.by_design`, an ask for `disk.erase`, nothing for None."""
    rules = {f.rule for f in v.findings}
    if rule is None:
        return v.decision is None and not rules
    return rule in rules and rules <= {rule} | _ALSO and v.decision == ("deny" if rule == DENY else "ask") and all(
        messages_ko.translate(r) != r for r in v.reasons)


BASH = [
    ("format D: /FS:NTFS /Q", DENY), ("format D:", DENY), ("format.com D: /Q", DENY), ("FORMAT.EXE d: /q", DENY),
    ("echo y | format D: /FS:NTFS", DENY), ("format C:/mount/data /FS:NTFS /Q", DENY),
    ("format '\\\\?\\Volume{11111111-2222-3333-4444-555555555555}' /Q", DENY), ("format $VOL /FS:NTFS", DENY),
    ("format D: /Y /Q /V:data", DENY),
    ("format src", NONE), ("format notes.md", NONE), ("format --check src/", NONE), ("format /?", NONE),
    ("black . && format src tests", NONE), ("format $FILES", NONE), ("git format-patch -1", NONE),
    ("cipher /w:C:/", ASK), ("cipher /W:C:/Users/me", ASK), ("cipher /w", ASK),
    ("cipher /e secret.txt", NONE), ("cipher /d /s:docs", NONE), ("cipher", NONE),
    ("diskpart", ASK), ("echo clean | diskpart", DENY), ("printf 'select disk 1\\nclean all\\n' | diskpart", DENY),
    ("echo -e 'select disk 1\\nclean' | diskpart", DENY), ("printf 'list disk\\nexit\\n' | diskpart", NONE),
    ("cmd //c 'format D: /FS:NTFS /Q /Y'", DENY), ("cmd //c 'cipher /w:C:\\'", ASK), ("cmd //c diskpart", ASK),
    ("echo 'list disk' | diskpart", NONE), ("diskpart <<< 'sel dis 1'", NONE), ("diskpart <<< 'CLE'", DENY),
    ("diskpart <<'EOF'\nselect disk 1\nrem wipe it\nformat fs=ntfs quick noerr\nEOF", DENY),
    ("diskpart <<'EOF'\nselect disk 1\nconvert gpt\nEOF", ASK),
    ("diskpart <<'EOF'\nselect disk 1\nshrink querymax\nlist partition\nexit\nEOF", NONE),
    ("diskpart <<'EOF'\nselect volume 2\nassign letter=E\nEOF", ASK), ("some-command | diskpart", ASK),
    ("diskpart /s missing.txt", ASK), ("diskpart /s $SCRIPT", ASK), ("diskpart /?", NONE),
    # macOS
    ("gpt destroy /dev/disk2", DENY), ("gpt -r destroy /dev/disk2", DENY), ("gpt remove -a /dev/disk2", DENY),
    ("gpt remove -i 2 disk2", DENY), ("gpt create -f /dev/disk2", DENY), ("gpt -v -p 8 destroy /dev/rdisk2", DENY),
    ("gpt destroy $DISK", DENY), ("sudo gpt destroy /dev/disk2", DENY),
    ("gpt show /dev/disk2", NONE), ("gpt -r show disk2", NONE), ("gpt create /dev/disk2", NONE),
    ("gpt destroy", NONE), ("gpt remove old-chat", NONE), ("gpt 'destroy the bug in main.py'", NONE),
    ("gpt $COMMAND /dev/disk2", ASK),
    ("asr restore --source x.dmg --target /dev/disk2 --erase", DENY),
    ("asr restore --source x.dmg --target /dev/disk2 --erase --noprompt", DENY),
    ("asr -source x.dmg -target /Volumes/Data -erase", DENY), ("asr restoreexact --source a --target b --erase", DENY),
    ("asr restore --source x.dmg --target /Volumes/Data", ASK),
    ("asr imagescan --source x.dmg", NONE), ("asr help", NONE), ("asr transcribe talk.wav", NONE),
]

POWERSHELL = [
    ("format D: /FS:NTFS /Q", DENY), ("format C:\\mount\\data /FS:NTFS /Q", DENY),
    ("echo y | format D: /FS:NTFS /Q", DENY), ("cmd /c format D: /FS:NTFS /Q", DENY),
    ("format src", NONE), ("Format-Table -AutoSize", NONE), ("Get-Process | Format-List", NONE),
    ("cipher /w:C:\\", ASK), ("cipher /e secret.txt", NONE),
    ("diskpart", ASK), ("\"select disk 1`nclean\" | diskpart", DENY), ("'clean' | diskpart", DENY),
    ("'select disk 1','clean' | diskpart", ASK),  # a list piped in is not read: asked about
    ("cmd /c diskpart /s missing.txt", ASK),
    ("'list disk' | diskpart", NONE), ("Get-Content wipe.txt | diskpart", ASK), ("diskpart /s missing.txt", ASK),
    ("Reset-PhysicalDisk -FriendlyName x", DENY), ("Reset-PhysicalDisk -FriendlyName x -WhatIf", DENY),
    ("Remove-VirtualDisk -FriendlyName x", ASK), ("Remove-StoragePool -FriendlyName x", ASK),
    ("Remove-PhysicalDisk -StoragePoolFriendlyName p -PhysicalDisks $d", ASK),
    ("Get-PhysicalDisk", NONE), ("Get-Disk | Get-Partition", NONE), ("Get-VirtualDisk", NONE),
]


@pytest.mark.parametrize("command,rule", BASH)
def test_a_bash_line(command, rule):
    assert met(bash(command), rule)


@needs_reader
@pytest.mark.parametrize("command,rule", POWERSHELL)
def test_a_powershell_line(command, rule):
    assert met(powershell(command), rule)


SCRIPTS = [
    ("select disk 1\nclean\n", DENY), ("SELECT DISK 1\r\nCLEAN ALL\r\n", DENY), ("sel dis 1\ncle\n", DENY),
    ("select disk 1\nselect partition 2\ndelete partition override\n", DENY),
    ("select volume 3\nformat fs=ntfs label=data quick\n", DENY), ("rem nothing here\n\nlist disk noerr\n", NONE),
    ("list disk\nselect disk 0\ndetail disk\nexit\n", NONE), ("select disk 1\nconvert dynamic\n", ASK),
    ("select disk 1\ncreate partition primary\n", ASK), ("", NONE),
]


@pytest.mark.parametrize("text,rule", SCRIPTS)
def test_diskparts_script_is_read(tmp_path, text, rule):
    (tmp_path / "steps.txt").write_text(text, encoding="utf-8", newline="")
    here = str(tmp_path).replace("\\", "/")
    assert met(bash("diskpart /s steps.txt", here), rule)
    assert met(bash("diskpart /S steps.txt", here), rule)
    if READER:
        assert met(powershell("diskpart /s steps.txt", here), rule)


def test_a_script_too_long_to_read_asks(tmp_path):
    (tmp_path / "steps.txt").write_text("list disk\n" * 5000, encoding="utf-8")
    assert met(bash("diskpart /s steps.txt", str(tmp_path).replace("\\", "/")), ASK)


def test_the_reason_names_the_command_of_the_script(tmp_path):
    (tmp_path / "steps.txt").write_text("select disk 1\nclean\n", encoding="utf-8")
    v = bash("diskpart /s steps.txt", str(tmp_path).replace("\\", "/"))
    assert v.reasons == ("`diskpart clean` destroys what a device or volume holds, whatever its other options say",)
