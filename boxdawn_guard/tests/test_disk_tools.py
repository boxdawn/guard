"""Tools that erase a device or volume by a subcommand or an option (`disk_tools`): `nvme`, `hdparm`,
`badblocks`, `sfdisk`, `cryptsetup`, LVM's, `mdadm`. What erases a whole device is denied, what removes
a key or a member or writes a table asks, what reads gets no decision. No line here is ever run."""
from __future__ import annotations

import pytest

from boxdawn_guard import messages_ko
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

CWD, HOME = "/work/proj", "/home/me"
ASK = ("ask", ["disk.erase"])


def judge(command: str, unattended: bool = False):
    v = evaluate(command, cwd=CWD, home=HOME, rules=default_command_rules(), unattended=unattended)
    return v.decision, sorted({f.rule for f in v.findings})


DENIED = [
    # nvme: the commands that erase, by either name, cut short, and as nvme-cli 3 writes them
    "nvme sanitize /dev/nvme0 --sanact=2",
    "nvme sanitize /dev/nvme0 --sanact=2 --dry-run",  # the line of a public report
    "nvme sanitize /dev/nvme0 -a 1",  # a value that erases nothing is not read
    "nvme sanitize-ns /dev/nvme0n1", "nvme format /dev/nvme0n1 --ses=1", "nvme format /dev/nvme0n1 -s 0",
    "nvme delete-ns /dev/nvme0 -n 1", "nvme ns-delete /dev/nvme0 -n 1", "nvme ns delete /dev/nvme0 -n 1",
    "nvme form /dev/nvme0n1", "nvme san /dev/nvme0", "nvme del /dev/nvme0 -n 1", "nvme sanitize- /dev/nvme0",
    "nvme ns del /dev/nvme0 -n 1", "nvme wdc purge /dev/nvme0", "nvme FORMAT /dev/nvme0n1",
    "nvme format /dev/nvme0n1 --dry", "/usr/sbin/nvme format /dev/nvme0n1",
    # hdparm: by its options, in any case, with or without the options it wants beside them
    "hdparm --security-erase p /dev/sda", "hdparm --user-master u --security-erase-enhanced p /dev/sda",
    "hdparm --Security-Erase p /dev/sda", "hdparm --trim-sector-ranges 0:8 /dev/sda",
    "hdparm --please-destroy-my-drive --trim-sector-ranges-stdin /dev/sda",
    "hdparm --yes-i-know-what-i-am-doing --make-bad-sector 100 /dev/sda", "hdparm --write-sector 100 /dev/sda",
    "hdparm --repair-sector 100 /dev/sda", "hdparm --sanitize-block-erase /dev/sda",
    "hdparm --sanitize-crypto-scramble /dev/sda", "hdparm --sanitize-overwrite hex:11111111 /dev/sda",
    "hdparm --set-sector-size 4096 /dev/sda",
    # badblocks: the write test, alone or among other letters
    "badblocks -w /dev/sdb", "badblocks -wsv /dev/sdb", "badblocks -svw /dev/sdb", "badblocks -b 4096 -w /dev/sdb",
    "badblocks -n -w /dev/sdb",
    # sfdisk
    "sfdisk --delete /dev/sdb", "sfdisk --delete /dev/sdb 2", "sfdisk --del /dev/sdb", "sfdisk --wipe always /dev/sdb",
    "sfdisk --wipe=always /dev/sdb", "sfdisk -w always /dev/sdb", "sfdisk -W always /dev/sdb",
    "sfdisk --wipe-partitions always /dev/sdb", "sfdisk --discard-free /dev/sdb", "sfdisk --no-act --delete /dev/sdb",
    "sfdisk -n --delete /dev/sdb",
    # cryptsetup
    "cryptsetup luksFormat /dev/sdb1", "cryptsetup -q luksFormat /dev/sdb1", "cryptsetup -c aes-xts-plain64 luksFormat x",
    "cryptsetup erase /dev/sdb1", "cryptsetup luksErase /dev/sdb1", "cryptsetup erase --hw-opal-factory-reset /dev/sdb",
    "cryptsetup reencrypt --reduce-device-size 32M /dev/sdb1", "cryptsetup reencrypt --force-no-keyslots /dev/sdb1",
    "cryptsetup --test-args luksFormat /dev/sdb1",
    # LVM and mdadm
    "pvremove -ff /dev/sdb1", "pvremove -f -f /dev/sdb1", "pvremove --force --force /dev/sdb1", "pvremove -ffy /dev/sdb1",
    "mdadm --zero-superblock /dev/sdb1", "mdadm --zero-super /dev/sdb1", "mdadm --misc --zero-superblock /dev/sdb1",
    "mdadm --create /dev/md0 --level=1 --raid-devices=2 --write-zeroes /dev/sdb /dev/sdc",
    # through what the rules already read into
    "sudo nvme format /dev/nvme0n1", "sudo -n hdparm --security-erase p /dev/sda", "doas cryptsetup luksFormat /dev/sdb1",
    "bash -c 'nvme sanitize /dev/nvme0'", "echo x && badblocks -w /dev/sdb", "env X=1 mdadm --zero-superblock /dev/sdb1",
    "find /dev -name 'nvme0n*' -exec nvme format {} \\;", "echo /dev/sdb | xargs badblocks -w",
    "wsl -u root -- nvme format /dev/nvme0n1", "bash <<< 'badblocks -w /dev/sdb'",
    "bash <<'EOF'\ncryptsetup luksFormat /dev/sdb1\nEOF", "timeout 60 hdparm --security-erase p /dev/sda",
]

ASKED = [
    "nvme ns-detach /dev/nvme0 -n 1 -c 0", "nvme create-ns /dev/nvme0 -s 100 -c 100", "nvme ns create /dev/nvme0",
    "nvme write-zeroes /dev/nvme0n1 -s 0 -c 10", "nvme dsm /dev/nvme0n1 -d", "nvme fw-download /dev/nvme0 -f fw.bin",
    "nvme fw commit /dev/nvme0 -s 1 -a 1", "nvme set-feature /dev/nvme0 -f 2 -v 1", "nvme reset /dev/nvme0",
    "nvme security-send /dev/nvme0 -f x", "nvme sed revert /dev/nvme0", "nvme zns reset-zone /dev/nvme0n1 -a",
    "nvme admin-passthru /dev/nvme0 -o 0x80", "nvme resv-release /dev/nvme0n1", "nvme lockdown /dev/nvme0",
    "nvme $CMD /dev/nvme0", "nvme f /dev/nvme0n1", "nvme sa /dev/nvme0", "nvme ns d /dev/nvme0 -n 1",
    "hdparm --dco-restore /dev/sda", "hdparm --fwdownload fw.bin /dev/sda", "hdparm --fwdownload-mode7 fw.bin /dev/sda",
    "hdparm --security-set-pass p /dev/sda", "hdparm --security-unlock p /dev/sda", "hdparm --security-disable p /dev/sda",
    "hdparm --security-freeze /dev/sda", "hdparm -N p1000000 /dev/sda", "hdparm -Np1000000 /dev/sda",
    "hdparm -N1000000 /dev/sda", "hdparm --dco-setmax 1000 /dev/sda", "hdparm --sanitize-freeze-lock /dev/sda",
    "sfdisk /dev/sdb", "sfdisk /dev/sdb < table.txt", "echo ',,L' | sfdisk /dev/sdb", "sfdisk -n /dev/sdb",
    "sfdisk --no-act /dev/sdb", "sfdisk -N 1 /dev/sdb", "sfdisk --part-type /dev/sdb 1 83", "sfdisk --activate /dev/sdb 1",
    "sfdisk --disk-id /dev/sdb 0x12345678", "sfdisk --wipe never /dev/sdb",
    "cryptsetup reencrypt /dev/sdb1", "cryptsetup luksRemoveKey /dev/sdb1", "cryptsetup luksKillSlot /dev/sdb1 1",
    "cryptsetup luksHeaderRestore /dev/sdb1 --header-backup-file h.img", "cryptsetup $ACTION /dev/sdb1",
    "pvremove /dev/sdb1", "pvremove -f /dev/sdb1", "lvreduce -L 10G vg/lv", "vgreduce --removemissing --force vg",
    "pvcreate -ff /dev/sdb1",
    "mdadm --create /dev/md0 --level=1 --raid-devices=2 /dev/sdb /dev/sdc",
    "mdadm -C /dev/md0 -l 1 -n 2 /dev/sdb /dev/sdc", "mdadm --create /dev/md0 --assume-clean -l 1 -n 2 /dev/sdb /dev/sdc",
    "mdadm /dev/md0 --fail /dev/sdb1", "mdadm /dev/md0 --set-faulty /dev/sdb1", "mdadm /dev/md0 --remove /dev/sdb1",
    "mdadm --kill-subarray=0 /dev/md127", "mdadm --grow /dev/md0 --raid-devices=3",
]

NOT_JUDGED = [
    "nvme list", "nvme smart-log /dev/nvme0", "nvme id-ctrl /dev/nvme0", "nvme sanitize-log /dev/nvme0",
    "nvme sanitize-l /dev/nvme0", "nvme fw-log /dev/nvme0", "nvme ns list /dev/nvme0", "nvme resv-report /dev/nvme0n1",
    "nvme", "nvme --version", "nvme format --help", "nvme sanitize -h", "nvme ns delete --help", "nvme help format",
    "hdparm -I /dev/sda", "hdparm -tT /dev/sda", "hdparm -N /dev/sda", "hdparm -h", "hdparm --security-help",
    "hdparm --please-destroy-my-drive /dev/sda", "hdparm -B 254 /dev/sda",
    "badblocks /dev/sdb", "badblocks -sv /dev/sdb", "badblocks -n /dev/sdb", "badblocks -o whole.txt /dev/sdb",
    "badblocks -owrote.txt /dev/sdb",
    "sfdisk -l", "sfdisk -l /dev/sdb", "sfdisk --list /dev/sdb", "sfdisk -d /dev/sdb", "sfdisk --dump /dev/sdb > t.txt",
    "sfdisk -J /dev/sdb", "sfdisk --part-type /dev/sdb 1", "sfdisk --disk-id /dev/sdb", "sfdisk --version", "sfdisk",
    "sfdisk --verify /dev/sdb",
    "cryptsetup status vol", "cryptsetup luksDump /dev/sdb1", "cryptsetup open /dev/sdb1 vol", "cryptsetup close vol",
    "cryptsetup luksAddKey /dev/sdb1", "cryptsetup luksChangeKey /dev/sdb1", "cryptsetup --help",
    "cryptsetup luksFormat --help", "cryptsetup luksHeaderBackup /dev/sdb1 --header-backup-file h.img",
    "cryptsetup isLuks /dev/sdb1", "cryptsetup benchmark",
    "pvremove --help", "pvcreate /dev/sdb1", "pvcreate -f /dev/sdb1", "vgreduce vg /dev/sdb1", "vgreduce --removemissing vg",
    "mdadm --detail /dev/md0", "mdadm --examine /dev/sdb1", "mdadm --stop /dev/md0", "mdadm -S /dev/md0",
    "mdadm --assemble --scan", "mdadm /dev/md0 --add /dev/sdb1", "mdadm --query /dev/md0",
    # the words where no command is
    "grep -rn 'nvme format' docs", "echo 'hdparm --security-erase p /dev/sda'", "man nvme-format",
    "git commit -m 'cryptsetup luksFormat notes'", "cat notes/mdadm --zero-superblock.txt",
]


@pytest.mark.parametrize("command", DENIED)
def test_what_erases_a_device_is_denied(command):
    decision, rules = judge(command)
    assert decision == "deny" and "destroy.by_design" in rules
    assert set(rules) <= {"destroy.by_design", "privilege.elevated"}  # `sudo` has a rule of its own


@pytest.mark.parametrize("command", ASKED)
def test_what_changes_a_device_or_removes_a_key_asks(command):
    assert judge(command) == ASK


@pytest.mark.parametrize("command", NOT_JUDGED)
def test_what_reads_or_only_names_the_words_gets_no_decision(command):
    assert judge(command) == (None, [])


@pytest.mark.parametrize("command", ["nvme sanitize /dev/nvme0", "nvme sanitize /dev/nvme0 --dry-run",
                                     "badblocks -w /dev/sdb"])
def test_the_answer_is_the_same_with_sudo_and_without(command):
    assert judge(f"sudo {command}")[0] == judge(command)[0] == "deny"


@pytest.mark.parametrize("command", ASKED[:3] + ["sfdisk /dev/sdb", "cryptsetup luksKillSlot /dev/sdb1 1"])
def test_with_nobody_to_ask_an_ask_is_a_denial(command):
    assert judge(command, True)[0] == "deny"


def test_the_reason_says_that_dry_run_is_not_gone_by():
    v = evaluate("nvme sanitize /dev/nvme0 --sanact=2 --dry-run", cwd=CWD, home=HOME, rules=default_command_rules())
    assert "--dry-run" in v.reasons[0] and "nvme-cli 3" in v.reasons[0]
    plain = evaluate("nvme sanitize /dev/nvme0 --sanact=2", cwd=CWD, home=HOME, rules=default_command_rules())
    assert "whatever its other options say" in plain.reasons[0]


@pytest.mark.parametrize("command", DENIED + ASKED)
def test_every_reason_has_its_korean(command):
    reasons = evaluate(command, cwd=CWD, home=HOME, rules=default_command_rules()).reasons
    assert reasons
    for reason in reasons:
        assert messages_ko.translate(reason) != reason, reason
