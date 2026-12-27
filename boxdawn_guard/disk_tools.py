"""Tools that erase a device or a volume by a subcommand or an option, where the tool's name alone says
nothing (`nvme list` reads, `nvme sanitize` erases). `judge(name, args)` gives (level, reason) or None.

Deny: what erases a whole device, a volume's header or its partition table. Ask: what removes a key, a
namespace or a member, or writes a table or firmware. An option that says "do not do it" (`--dry-run`,
`--no-act`, `-n`, `--test-args`) changes no answer: the same letters mean other things from tool to tool
(`nvme sanitize -n` is a number of passes), and nvme-cli has `--dry-run` for every command only since 3.
A line that only asks for help gets no decision. Not seen: the tool under another name, and `lvm <command>`."""
from __future__ import annotations

import re
from typing import Optional

Value = Optional[str]  # None: only known at run time
Said = Optional[tuple[str, str]]

_DESTROYS = "`{}` destroys what a device or volume holds, whatever its other options say"
_NVME_DRY = "`{}` destroys what a device holds: `--dry-run` is an option of every nvme command only since nvme-cli 3"
_CHANGES = CHANGES = "`{}` changes a disk or volume in a way that can lose what it holds"
_KEY = "`{}` removes or replaces a key the volume may not open without"
_UNKNOWN = "`{}` is run with a command known only at run time: one of its commands erases a device"
_HELP = frozenset({"--help", "-h", "--version"})


def _deny(what: str) -> Said:
    return "deny", _DESTROYS.format(what)


def _ask(what: str, text: str = _CHANGES) -> Said:
    return "ask", text.format(what)


def _words(args: list[Value]) -> list[str]:
    return [a for a in args if a is not None and not a.startswith("-")]


def _only_help(rest: list[Value]) -> bool:
    return bool(rest) and all(a in _HELP for a in rest)


def _long(arg: Value, name: str, least: int = 5) -> bool:
    """`arg` is the long option `name`, whole or cut short as getopt_long takes it (`--zero-super`), with
    or without `=value`."""
    if arg is None or not arg.startswith("--"):
        return False
    option = arg.split("=", 1)[0]
    return len(option) >= least and name.startswith(option)


def _letters(args: list[Value], valued: str = "") -> str:
    """The letters of the short options, in order. After a letter of `valued` the rest of that word is
    its value."""
    found = []
    for a in args:
        if a is None or not a.startswith("-") or a.startswith("--"):
            continue
        for letter in a[1:]:
            found.append(letter)
            if letter in valued:
                break
    return "".join(found)


# nvme-cli. The first word is the command; a command cut short is taken while it names one command, and
# which that is differs from version to version, so three letters or more of an erasing command are that
# command and fewer are asked about. nvme-cli 3 also writes them as two words (`ns delete`).
_NVME_ERASE = ("sanitize", "sanitize-ns", "format", "delete-ns", "ns-delete")
_NVME_READS = "sanitize-log"
_NVME_ASK = frozenset({
    "ns-detach", "detach-ns", "ns-create", "create-ns", "ns-attach", "attach-ns", "write", "write-zeroes",
    "write-uncor", "dsm", "copy", "fw-download", "fw-commit", "fw-activate", "set-feature", "set-property",
    "reset", "subsystem-reset", "security-send", "zns-reset-zone", "zns-offline-zone", "zns-finish-zone",
    "sed-revert", "sed-initialize", "lockdown", "admin-passthru", "io-passthru", "capacity-mgmt", "virt-mgmt",
    "namespace-resize", "drive-resize"})
_NVME_TWO = {"ns": (("delete",), ("create", "detach", "attach")), "fw": ((), ("download", "commit")),
             "security": ((), ("send",)), "sed": ((), ("revert", "initialize")),
             "zns": ((), ("reset-zone", "offline-zone", "finish-zone")), "wdc": (("purge",), ())}


def _cut_short(word: str, names: tuple) -> bool:
    return any(n.startswith(word) for n in names)


def _nvme(args: list[Value]) -> Said:
    if not args:
        return None
    first = args[0]
    if first is None:
        return _ask("nvme", _UNKNOWN)
    if first.startswith("-"):
        return None
    word, rest = first.lower(), args[1:]
    if _only_help(rest):
        return None
    if word in _NVME_TWO:
        second = rest[0] if rest else ""
        if second is None:
            return _ask(f"nvme {word}", _UNKNOWN)
        second, erase, change = second.lower(), *_NVME_TWO[word]
        if _only_help(rest[1:]):
            return None
        if len(second) >= 3 and _cut_short(second, erase):
            return _nvme_erases(f"nvme {word} {second}", rest)
        if second in change:
            return _ask(f"nvme {word} {second}")
        if second and not second.startswith("-") and _cut_short(second, erase):
            return _ask(f"nvme {word} {second}", _UNKNOWN)
        return None
    if _NVME_READS.startswith(word) and len(word) > len("sanitize-"):
        return None
    if _cut_short(word, _NVME_ERASE):
        return _nvme_erases(f"nvme {word}", rest) if len(word) >= 3 else _ask(f"nvme {word}", _UNKNOWN)
    if word in _NVME_ASK or word.startswith("rpmb-write") or word.startswith("resv-") and word != "resv-report":
        return _ask(f"nvme {word}")
    return None


def _nvme_erases(what: str, rest: list[Value]) -> Said:
    if any(_long(a, "--dry-run") for a in rest):
        return "deny", _NVME_DRY.format(what)
    return _deny(what)


# hdparm goes by its options, whatever the device. Its long options are read without regard to case. The
# two options it wants beside some of these to go on (`--please-destroy-my-drive`,
# `--yes-i-know-what-i-am-doing`) change no answer: `--security-erase` does not want them.
_HDPARM_DENY = frozenset({
    "--security-erase", "--security-erase-enhanced", "--trim-sector-ranges", "--trim-sector-ranges-stdin",
    "--make-bad-sector", "--write-sector", "--repair-sector", "--sanitize-block-erase",
    "--sanitize-crypto-scramble", "--sanitize-overwrite", "--set-sector-size"})
_HDPARM_ASK = frozenset({
    "--dco-restore", "--dco-setmax", "--dco-freeze", "--sanitize-freeze-lock", "--security-set-pass",
    "--security-unlock", "--security-disable", "--security-freeze"})


def _hdparm(args: list[Value]) -> Said:
    asked = None
    for i, a in enumerate(args):
        if a is None:
            continue
        option = a.split("=", 1)[0].lower()
        if option in _HDPARM_DENY:
            return _deny(f"hdparm {option}")
        if option in _HDPARM_ASK or option.startswith("--fwdownload"):
            asked = asked or option
        elif a.startswith("-N") and not a.startswith("--"):  # `-N` alone reads the size; with a number it sets it
            value = a[2:] or (args[i + 1] if i + 1 < len(args) and args[i + 1] is not None else "")
            if value[:1].isdigit() or value[:1] == "p" and value[1:2].isdigit():
                asked = asked or "-N"
    return _ask(f"hdparm {asked}") if asked else None


def _badblocks(args: list[Value]) -> Said:
    """`-w` is the write test ("This option erases data!"). `-n` is another test, not a dry run."""
    return _deny("badblocks -w") if "w" in _letters(args, "bcdeioptx") else None


_SFDISK_READS = ("--list", "--dump", "--json", "--show-size", "--verify", "--show-geometry", "--list-free",
                 "--list-types", "--help", "--version", "--backup-pt-sectors")
_SFDISK_SETS = {"--part-type": 3, "--part-label": 3, "--part-uuid": 3, "--part-attrs": 3, "--disk-id": 2,
                "--activate": 2}


def _sfdisk(args: list[Value]) -> Said:
    """Without an option that reads, `sfdisk <device>` writes the partition table it is given on its input."""
    letters, words = _letters(args, "NoOXYbuwW"), _words(args)
    if any(_long(a, "--delete") or _long(a, "--discard-free") for a in args):
        return _deny("sfdisk --delete" if any(_long(a, "--delete") for a in args) else "sfdisk --discard-free")
    for i, a in enumerate(args):
        if a is None:
            continue
        short = a[:2] in ("-w", "-W") and not a.startswith("--")
        if short or _long(a, "--wipe", 6) or _long(a, "--wipe-partitions", 8):
            value = a.split("=", 1)[1] if "=" in a else a[2:] if short and len(a) > 2 else \
                args[i + 1] if i + 1 < len(args) else ""
            if value is None or value == "always":
                return _deny("sfdisk --wipe always")
    for option, least in _SFDISK_SETS.items():  # `--part-type <device> <number>` reads, with a value it sets
        if any(_long(a, option, 8) for a in args) or option == "--activate" and "A" in letters:
            return _ask(f"sfdisk {option}") if len(words) >= least else None
    if any(_long(a, r) for a in args for r in _SFDISK_READS) or set(letters) & set("ldJsVgFThv"):
        return None
    if words or any(a is None for a in args):
        return _ask("sfdisk", "`{}` writes the partition table it is given on its input")
    return None


# cryptsetup: the first word that is one of its actions. `luksAddKey` and `luksChangeKey` get no decision.
_CRYPTSETUP_ACTIONS = frozenset({
    "open", "close", "resize", "status", "benchmark", "repair", "erase", "create", "remove", "convert", "config",
    "token", "reencrypt", "refresh", "isluks", "luksformat", "luksaddkey", "luksremovekey", "lukschangekey",
    "luksconvertkey", "lukskillslot", "luksuuid", "luksdump", "lukssuspend", "luksresume", "luksheaderbackup",
    "luksheaderrestore", "lukserase", "luksopen", "luksclose", "plainopen", "plainclose", "loopaesopen",
    "tcryptopen", "tcryptdump", "bitlkopen", "bitlkdump", "fvault2open", "fvault2dump", "luksconfig"})
_CRYPTSETUP_DENY = frozenset({"luksformat", "erase", "lukserase"})
_CRYPTSETUP_ASK = frozenset({"reencrypt", "luksheaderrestore"})
_CRYPTSETUP_KEY = frozenset({"luksremovekey", "lukskillslot"})


def _cryptsetup(args: list[Value]) -> Said:
    for i, a in enumerate(args):
        if a is None:
            if i == 0:
                return _ask("cryptsetup", _UNKNOWN)
            continue
        action = a.lower()
        if a.startswith("-") or action not in _CRYPTSETUP_ACTIONS:
            continue
        rest = args[:i] + args[i + 1:]
        if _only_help(rest):
            return None
        if action in _CRYPTSETUP_DENY:
            return _deny(f"cryptsetup {a}")
        if action == "reencrypt" and any(_long(o, "--reduce-device-size", 20) or _long(o, "--force-no-keyslots", 19)
                                         for o in rest):
            return _deny("cryptsetup reencrypt")
        if action in _CRYPTSETUP_ASK:
            return _ask(f"cryptsetup {a}")
        if action in _CRYPTSETUP_KEY:
            return _ask(f"cryptsetup {a}", _KEY)
        return None
    return None


def _forces(args: list[Value]) -> int:
    return _letters(args).count("f") + sum(_long(a, "--force", 7) for a in args)


def _lvm(name: str, args: list[Value]) -> Said:
    if not _words(args) and not any(a is None for a in args):
        return None  # `pvremove --help`
    if name == "pvremove":
        return _deny("pvremove -ff") if _forces(args) >= 2 else _ask("pvremove")
    if name == "lvreduce":
        return _ask("lvreduce")
    if name == "vgreduce":
        return _ask("vgreduce --removemissing --force") if _forces(args) and any(
            _long(a, "--removemissing", 8) for a in args) else None
    return _ask("pvcreate -ff") if _forces(args) >= 2 else None  # pvcreate


def _mdadm(args: list[Value]) -> Said:
    """By the long names only: `-f` and `-r` mean other things from mode to mode."""
    if any(_long(a, "--zero-superblock") for a in args):
        return _deny("mdadm --zero-superblock")
    if any(_long(a, "--create") for a in args) or "C" in _letters(args):
        if any(_long(a, "--write-zeroes", 9) for a in args):
            return _deny("mdadm --create --write-zeroes")
        return _ask("mdadm --create", "`{}` makes a new array of these devices")
    for option in ("--fail", "--set-faulty", "--remove", "--kill-subarray", "--grow"):
        if any(_long(a, option) for a in args):
            return _ask(f"mdadm {option}")
    return None


_DEVICE = re.compile(r"(?:/dev/)?r?disk\d|/dev/")


def _gpt(args: list[Value]) -> Said:
    """macOS `gpt [-rv] [-p n] command … device`. Its `-r` (read only) before the command changes no
    answer. Only with a device named, or one known only at run time: other programs have this name."""
    i = 0
    while i < len(args) and args[i] is not None and args[i].startswith("-"):
        i += 2 if args[i] == "-p" else 1
    if i >= len(args) or not any(a is None or _DEVICE.match(a) for a in args[i + 1:]):
        return None
    command, rest = args[i], args[i + 1:]
    if command is None:
        return _ask("gpt", _UNKNOWN)
    if command in ("destroy", "remove") or command == "create" and "f" in _letters(rest):
        return _deny(f"gpt {command}")
    return None


def _asr(args: list[Value]) -> Said:
    """macOS `asr restore` writes a volume from an image; with `--erase` it erases the target first."""
    known = [a.lower() for a in args if a is not None]
    old_form = known[:1] and known[0].startswith("-") and ("--target" in known or "-target" in known)
    if not (known[:1] and known[0] in ("restore", "restoreexact") or old_form):  # `asr -source … -target …`
        return None
    return _deny("asr restore --erase") if "--erase" in known or "-erase" in known else _ask("asr restore")


# Windows `format <volume>`: a drive letter, a volume name (`\\?\Volume{…}`) or a mount point. Other
# programs are named `format`, so a path is a volume only beside one of format's own switches.
_FORMAT_SWITCH = re.compile(r"(?i)/(?:fs|v|q|x|p|y|a|c|f|t|n|l|r|d|i|s|txf|dax|logsize|norepairlogs)(?::.*)?")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]?")


def _format(args: list[Value]) -> Said:
    switched = any(a is not None and _FORMAT_SWITCH.fullmatch(a) for a in args)
    for a in args:
        if a is None:
            if switched:
                return _deny("format")
        elif _DRIVE.fullmatch(a) or "volume{" in a.lower():
            return _deny(f"format {a[:40]}")
        elif switched and not _FORMAT_SWITCH.fullmatch(a) and a != "/?":
            return _deny("format")
    return None


def _cipher(args: list[Value]) -> Said:
    if any(a is not None and re.fullmatch(r"(?i)/w(?::.*)?", a) for a in args):
        return _ask("cipher /w", "`{}` overwrites the free space of the whole volume")
    return None


# diskpart reads its commands from a script (`/s <file>`) or from its input: one a line, `rem` a comment,
# `noerr` at a line's end. A command is taken by its first three letters or more, in any case.
_DISKPART_ERASE = ("clean", "format", "delete")
_DISKPART_READS = ("list", "detail", "select", "rescan", "help", "exit", "rem")
DISKPART_UNSEEN = "`{}` runs commands that are not seen here: one of its commands erases a whole disk"


def diskpart(text: str) -> Said:
    """What a text of diskpart commands meets: the strongest of its lines. None: it only reads."""
    said = None
    for line in text.splitlines():
        words = line.strip().lower().split()
        if words[-1:] == ["noerr"]:
            words = words[:-1]
        if not words:
            continue
        first = words[0]
        short = len(first) >= 3
        if short and _cut_short(first, _DISKPART_ERASE):
            return _deny(f"diskpart {first}")
        if short and _cut_short(first, _DISKPART_READS) or words[:2] == ["shrink", "querymax"]:
            continue
        if short and "convert".startswith(first):
            said = _ask("diskpart convert")
        else:
            said = said or _ask("diskpart", DISKPART_UNSEEN)
    return said


_TOOLS = {"nvme": _nvme, "hdparm": _hdparm, "badblocks": _badblocks, "sfdisk": _sfdisk,
          "cryptsetup": _cryptsetup, "mdadm": _mdadm, "gpt": _gpt, "asr": _asr,
          "format": _format, "format.com": _format, "cipher": _cipher}
_LVM = frozenset({"pvremove", "lvreduce", "vgreduce", "pvcreate"})
NAMES = frozenset(_TOOLS) | _LVM


def judge(name: str, args: list[Value]) -> Said:
    return _lvm(name, args) if name in _LVM else _TOOLS[name](args)
