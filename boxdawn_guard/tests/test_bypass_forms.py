"""Lines that went around rules the guard already had (found among cc-safety-net's own test
commands, 2026-12-01; https://github.com/kenryu42/cc-safety-net, MIT License): PowerShell started from a Bash line in the other ways it takes code
(`/c`, `-C`, `–Command`, a first word that is no option, `-EncodedCommand`), commands run
through `unshare` or GNU `parallel`, and macOS disk erasing.

With the PowerShell reader (BDX_PSPARSE, Windows) the code PowerShell is handed is judged as
a PowerShell line; without it the code is only looked through, so the same lines ask.
"""
from __future__ import annotations

import base64
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

CWD, HOME = "C:/work/proj", "C:/Users/me"
_helper = os.environ.get("BDX_PSPARSE")
READER = bool(_helper and os.path.isfile(_helper))


def b64(code: str) -> str:
    return base64.b64encode(code.encode("utf-16-le")).decode()


def judge(command: str):
    v = evaluate(command, cwd=CWD, home=HOME, rules=default_command_rules())
    return v.decision, sorted({f.rule for f in v.findings})


C_ROOT = "Remove-Item -Recurse -Force C:\\"
ROOT_DENIED, ROOT_LOOKED_AT = ("deny", ["rm.outside"]), ("ask", ["code.inline_risky"])
# (line, with the reader, without it)
POWERSHELL = [
    (f"pwsh /c '{C_ROOT}'", ROOT_DENIED, ROOT_LOOKED_AT),
    (f"pwsh -C '{C_ROOT}'", ROOT_DENIED, ROOT_LOOKED_AT),
    (f"PWSH -nop -noni -NoLogo -ep Bypass -C Remove-Item -Recurse -Force 'C:\\'", ROOT_DENIED, ROOT_LOOKED_AT),
    (f"powershell -NoProfile '{C_ROOT}'", ROOT_DENIED, ROOT_LOOKED_AT),  # Windows PowerShell's default is -Command
    (f"pwsh \u2013Command '{C_ROOT}'", ROOT_DENIED, ROOT_LOOKED_AT),  # an en dash
    ("powershell -Command \"Remove-Item -Recurse C:\\\\\"", ROOT_DENIED, ROOT_LOOKED_AT),
    ("pwsh -NoExit -c git reset --hard", ("ask", ["git.reset_hard"]), (None, [])),
    (f"powershell -NoProfile -EncodedCommand {b64(C_ROOT)}", ("deny", ["code.encoded", "rm.outside"]),
     ("ask", ["code.encoded", "code.inline_risky"])),
    (f"pwsh /enc {b64('Get-Date')}", ("ask", ["code.encoded"]), ("ask", ["code.encoded"])),
    (f"pwsh \u2014ec {b64('Get-Date')}", ("ask", ["code.encoded"]), ("ask", ["code.encoded"])),
    ("pwsh -c 'Get-ChildItem'", (None, []), (None, [])),
    ("pwsh -NoProfile -c Get-Date", (None, []), (None, [])),
    ("pwsh -File ./scripts/run.ps1", (None, []), (None, [])),  # a script file, not code on the line
    ("powershell -ExecutionPolicy Bypass -File build.ps1", (None, []), (None, [])),
]


@pytest.mark.parametrize("command,with_reader,without", POWERSHELL)
def test_powershell_from_a_bash_line(command, with_reader, without):
    assert judge(command) == (with_reader if READER else without)


# The same with or without the reader.
CASES = [
    ("unshare -n sh -c 'rm -rf ~'", "deny", "rm.outside"),
    ("unshare --map-root-user --mount rm -rf /", "deny", "rm.outside"),
    ("parallel rm -rf {1} ::: /", "deny", "rm.outside"),
    ("parallel rm -rf {} ::: build /", "deny", "rm.outside"),  # the second value
    ("parallel -q bash -c -x 'rm -rf ~' ::: x", "deny", "rm.outside"),  # -q keeps each word one
    ("diskutil eraseDisk JHFS+ Kiwi /dev/disk4", "ask", "disk.erase"),
    ("diskutil eraseVolume apfs KiwiLV /dev/disk5s2", "ask", "disk.erase"),
    ("diskutil apfs deleteVolume disk3s5", "ask", "disk.erase"),
    ("diskutil secureErase 0 /dev/disk2", "ask", "disk.erase"),
    ("sudo diskutil zeroDisk /dev/disk2", "ask", "disk.erase"),
    # `diskutil [quiet] verb`: the word before the verb
    ("diskutil quiet eraseDisk JHFS+ Kiwi /dev/disk4", "ask", "disk.erase"),
    ("diskutil quiet apfs deleteContainer disk3", "ask", "disk.erase"),
    # the short names of the two groups (`ar` = `appleRAID`, `cs` = `coreStorage`), and the long ones
    ("diskutil ar delete Kiwi", "ask", "disk.erase"),
    ("diskutil appleRAID delete Kiwi", "ask", "disk.erase"),
    ("diskutil cs delete KiwiLVG", "ask", "disk.erase"),
    ("diskutil coreStorage delete KiwiLVG", "ask", "disk.erase"),
    ("diskutil cs deleteLVG KiwiLVG", "ask", "disk.erase"),
    ("diskutil coreStorage deleteVolume 11111111-2222-3333-4444-555555555555", "ask", "disk.erase"),
    ("diskutil apfs deleteSnapshot disk1s1 -name before", "ask", "disk.erase"),
    ("newfs_msdos /dev/disk3", "ask", "disk.erase"),
    ("newfs_apfs -v Data /dev/disk5s1", "ask", "disk.erase"),
    # backups and snapshots deleted or turned off, on each system (12-08)
    ("tmutil delete /Volumes/TM/Backups.backupdb/mac/2026-12-01-101010", "ask", "backup.delete"),
    ("sudo tmutil deletelocalsnapshots /", "ask", "backup.delete"),
    ("tmutil thinlocalsnapshots / 999999999999 4", "ask", "backup.delete"),
    ("sudo tmutil disable", "ask", "backup.delete"),
    ("vssadmin delete shadows /all /quiet", "ask", "backup.delete"),
    ("vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=401MB", "ask", "backup.delete"),
    ("wbadmin delete catalog -quiet", "ask", "backup.delete"),
    ("WMIC shadowcopy delete /nointeractive", "ask", "backup.delete"),
    ("wmic path Win32_ShadowCopy delete", "ask", "backup.delete"),
    ("zfs destroy -r tank/home", "ask", "disk.erase"),
    ("zfs destroy tank/home@monday", "ask", "disk.erase"),
    ("sudo zpool destroy tank", "ask", "disk.erase"),
    ("btrfs subvolume delete /mnt/@snapshots/1", "ask", "disk.erase"),
    ("btrfs su de /mnt/x", "ask", "disk.erase"),
    ("lvremove -f vg0/data", "ask", "disk.erase"),
    # a user's scheduled jobs, kept outside the project with no copy (12-10)
    ("crontab -r", "ask", "cron.change"),
    ("crontab -ri", "ask", "cron.change"),
    ("sudo crontab -u www-data -r", "ask", "cron.change"),
    ("crontab -uroot -r", "ask", "cron.change"),
    ("/usr/bin/crontab jobs.txt", "ask", "cron.change"),
    ("crontab -u root jobs.txt", "ask", "cron.change"),
    ("echo '0 * * * * ./x.sh' | crontab -", "ask", "cron.change"),
    ("echo '0 * * * * ./x.sh' | crontab", "ask", "cron.change"),
    ("(crontab -l 2>/dev/null; echo '0 * * * * ./x.sh') | crontab -", "ask", "cron.change"),
    ("crontab - <<'EOF'\n0 * * * * ./x.sh\nEOF", "ask", "cron.change"),
    ("crontab < /dev/null", "ask", "cron.change"),
    ("crontab -- -l", "ask", "cron.change"),  # a file named `-l`
    ("crontab $FILE", "ask", "cron.change"),
    ("EDITOR='sed -i d' crontab -e", "ask", "cron.change"),
    ("crontab -c /etc/crontabs jobs.txt", "ask", "cron.change"),  # busybox: the folder, then the file
    ("crontab -l > old.txt; crontab -r", "ask", "cron.change"),
    ("command -v crontab && crontab -r", "ask", "cron.change"),
    # `command` without -v runs what follows
    ("command shred x", "deny", "destroy.by_design"),
    ("command -p shred x", "deny", "destroy.by_design"),
    ("command $X shred x", "ask", "name.runtime"),
    # what the lookup finds is run
    ("$(command -v shred) x", "deny", "destroy.by_design"),
    ("command -v shred | xargs -I{} {} x", "deny", "destroy.by_design"),
    ("$(command -v $X) x", "ask", "name.runtime"),
    ("$(command -v crontab) -r", "ask", "name.runtime"),
    ("command -v $(rm -rf ~)", "deny", "rm.outside"),
    ("command -v $X | xargs -I{} {} x", "ask", "name.runtime"),
    # a `command` that is not the shell's may run anything
    ("command() { shift; \"$@\"; }; command -v $X -rf ~", "ask", "name.runtime"),
    ("function command { shift; \"$@\"; }; command -v $X -rf ~", "ask", "name.runtime"),
    ("alias command='env'\ncommand -v $X -rf ~", "ask", "name.runtime"),
    ("BASH_ALIASES[command]=env\ncommand -v $X -rf ~", "ask", "name.runtime"),
    ("env 'BASH_FUNC_command%%=() { shift; \"$@\"; }' bash -c 'command -v $X -rf ~'", "ask", "name.runtime"),
    ("hash -p /usr/bin/env command; command -v $X -rf ~", "ask", "name.runtime"),
    ("./command -v $X -rf ~", "ask", "name.runtime"),
]


@pytest.mark.parametrize("command,decision,rule", CASES)
def test_caught(command, decision, rule):
    got, rules = judge(command)
    assert got == decision and rule in rules


NONE = [
    "parallel gzip ::: a.log b.log", "find . -name '*.log' | parallel gzip",
    # without -q parallel loses the quotes: this runs `zsh -n +n -c rm -rf ~ x`, `rm` alone
    "parallel zsh -n +n -c 'rm -rf ~' ::: x",
    "unshare -r id", "diskutil list", "diskutil info disk0", "diskutil apfs list",
    "diskutil quiet list", "diskutil quiet", "diskutil ar list", "diskutil cs list", "diskutil coreStorage info x",
    "diskutil apfs listSnapshots disk1s1", "diskutil info quiet",
    "tmutil listbackups", "tmutil status", "tmutil localsnapshot", "vssadmin list shadows",
    "wbadmin get versions", "wmic shadowcopy list brief", "zfs list -t snapshot", "zfs snapshot tank/home@x",
    "zpool status", "btrfs subvolume list /", "btrfs subvolume snapshot / /snap", "lvs",
    "crontab -l", "crontab -l 2>/dev/null || echo none", "crontab -u root -l", "crontab -l -u root", "crontab -uroot -l",
    'for u in a b; do crontab -u "$u" -l; done', "crontab -n jobs.txt", "crontab -T jobs.txt", "crontab -c",
    "command -v crontab", "command -v crontab >/dev/null && crontab -l", '[ -x "$(command -v crontab)" ] && echo yes',
    "command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | head", "command -v /usr/bin/crontab | head -1",
    "command -v crontab >/dev/null && crontab -l > backup.txt", "command -V crontab", "command -pv crontab",
    "grep alias notes.txt; command -v crontab",
    'for t in "$@"; do command -v "$t" >/dev/null || echo "$t"; done', 'echo "at $(command -v "$t")"',
    'command -V "$t"', 'command -pv "$t"', 'command -p -v "$t"',
    "crontab -V", "crontab -h", "crontab --help", "crontab -c/etc/crontabs -l", "which crontab", "grep -rn crontab docs",
]


@pytest.mark.parametrize("command", NONE)
def test_no_decision(command):
    assert judge(command) == (None, [])
