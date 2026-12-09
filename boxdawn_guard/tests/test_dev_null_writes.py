"""`dd … of=/dev/null` writes into a device that keeps nothing, as `> /dev/null` does, and dd
never replaces the file it writes to; the guard denied it as a write outside the project (seen
12-01 on the first-install screen). Only `of=/dev/null` written as it is: a value from a variable
is judged as before. `cp`, `install` and `mv` onto the device are judged as before: `install`,
`mv` and some of cp's options replace the device file or change it, which as root is the
system's /dev/null."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())


def judged(command):
    v = evaluate(command, **KW)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    "dd if=/dev/zero of=/dev/null count=1", "dd if=big.iso of=/dev/null bs=1M status=progress",
    "dd if=x.bin of=/dev/stdout", "dd of=/dev/stderr < x", "dd if=x of=/dev/null oflag=direct conv=fsync",
    "timeout 5 dd if=/dev/zero of=/dev/null bs=1M", "dd if=/dev/zero of=/dev/null count=1 2>/dev/null; echo ok",
    "bash -c 'dd if=/dev/zero of=/dev/null count=1'",
])
def test_dd_written_into_a_harmless_device_is_not_judged(command):
    assert judged(command) == (None, set())


def test_sudo_is_still_asked_about_for_itself():
    assert judged("sudo dd if=/dev/sda of=/dev/null bs=1M count=100") == ("ask", {"privilege.elevated"})


@pytest.mark.parametrize("command, decision, rule", [
    # dd: somewhere else, or a path like it that is not the device itself
    ("dd if=/dev/zero of=/dev/sda", "deny", "dd.disk_device"),
    ("dd if=/dev/zero of=/dev/null of=/etc/passwd", "deny", "dd.outside"),
    ("dd if=/dev/zero of=/dev/./null", "deny", "dd.outside"),
    ("dd if=/dev/zero of=/dev/nullx", "deny", "dd.outside"),
    ("dd if=x of=$OUT", "ask", "dd.runtime"),
    # dd: the device's name not written as it is, as before
    ("N=/dev/null; dd if=x of=$N", "deny", "dd.outside"),
    ("N=/dev/null; dd if=x of=/dev/null of=$N", "deny", "dd.outside"),
    ('dd if=x "of=/dev/null"', "deny", "dd.outside"),
    ("find . -name x -exec dd if={} of=/dev/null \\;", "deny", "dd.outside"),
    # cp, install and mv onto the device, as before
    ("cp x /dev/null", "ask", "cp.outside"),
    ("cp -p x /dev/null", "ask", "cp.outside"),
    ("cp --remove-destination x /dev/null", "ask", "cp.outside"),
    ("install x /dev/null", "ask", "cp.outside"),
    ("mv x /dev/null", "ask", "mv.outside"),
    ("cp x /etc/hosts", "ask", "cp.outside"),
])
def test_what_is_not_dd_into_the_device_as_written_is_judged_as_before(command, decision, rule):
    got_decision, rules = judged(command)
    assert got_decision == decision and rule in rules
