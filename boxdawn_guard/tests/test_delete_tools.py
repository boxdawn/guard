"""`rimraf`, `del` (del-cli) and `shx rm` are judged as `rm -rf` and `rm` are, run by name or through a package
runner (npx, pnpm dlx, yarn dlx, bunx, npm exec …), in Bash and in PowerShell.
"""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.powershell_guard import evaluate_powershell  # noqa: E402

RULES = default_command_rules()
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def bash(command):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)


def powershell(command):
    return evaluate_powershell(command, cwd=r"C:\work\proj", home=r"C:\Users\me", rules=RULES)


def seen(verdict):
    return (verdict.decision, sorted({f.rule for f in verdict.findings})) if verdict else (None, [])


@pytest.mark.parametrize("command", [
    "rimraf ~/x", "./node_modules/.bin/rimraf ~/x", "rimraf -- ~/x", "del ~/x", "del-cli --force ~/x",
    "shx rm -rf ~/x", "npx rimraf ~/x", "npx -y rimraf ../../x", "npx --yes rimraf@5 ~/x",
    "npx --package rimraf rimraf ~/x", "pnpm dlx rimraf ~/x", "pnpm exec rimraf ~/x", "pnpm rimraf ~/x",
    "yarn dlx del-cli ~/x", "yarn rimraf ~/x", "yarn run rimraf ~/x", "bunx rimraf ~/x", "bun x rimraf ~/x",
    "npm exec -- rimraf ~/x", "npm x rimraf ~/x", "npm --prefix sub exec rimraf ~/x", "npx shx rm -rf ~/x",
    "npx -c 'rimraf ~/x'", "npx --call='tsc && rimraf ~/x'", "pnpm exec -c 'rimraf ~/x'",
    "npx concurrently 'rimraf ~/x' 'tsc -w'",
    "yarn workspace web rimraf ~/x", "yarn workspaces foreach -A run rimraf ~/x", "pnpm -r exec rimraf ~/x",
    "pnpm recursive exec rimraf ~/x", "corepack pnpm dlx rimraf ~/x", "corepack yarn rimraf ~/x",
    "npm --yes true exec rimraf ~/x", "npm exe rimraf ~/x", "yarn workspaces foreach -j 2 -A run rimraf ~/x",
    "npx --yes git+https://github.com/isaacs/rimraf.git ~/x", "npx --yes isaacs/rimraf#v5.0.10 ~/x",
    "pnpm dlx https://registry.npmjs.org/rimraf/-/rimraf-5.0.10.tgz ~/x", "npx -p shx shx rm -rf ~/x",
    "npx -c 'FOO=1 rimraf ~/x'", "npx -c 'if true; then rimraf ~/x; fi'", "yarn exec 'FOO=1 rimraf ~/x'",
    "del -f ~/x -- -d", "del-cli --dry-run ~/x", "npx shx rm -rf '{../x,y}'", "rimraf -g './{..,y}/x'",
    "npx rimraf@3 -/../../x",
])
def test_a_delete_tool_reaching_outside_the_project_is_refused(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("command", [
    "pnpm -C .. exec rimraf x", "pnpm --dir=.. dlx rimraf x", "yarn --cwd .. rimraf x",
    "npm --prefix .. exec rimraf x", "corepack pnpm -C .. dlx rimraf x",
])
def test_a_path_is_also_read_from_the_folder_the_runner_is_told_to_run_in(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("command", [
    "pnpm -C packages/web exec rimraf dist", "npx -c 'tsc && vite build'", "yarn exec tsc --noEmit",
])
def test_a_runner_line_that_deletes_nothing_outside_is_not_asked(command):
    assert seen(bash(command)) == (None, [])


@pytest.mark.parametrize("command", ['rimraf "$DIR"', "find . -name x | xargs rimraf"])
def test_a_delete_tool_given_a_path_known_only_at_run_time_is_refused(command):
    assert seen(bash(command)) == ("deny", ["rm.runtime"])


@pytest.mark.parametrize("command", [
    "npx rimraf dist", "npx rimraf node_modules dist build", "pnpm dlx rimraf dist", "rimraf ./dist",
    "yarn run rimraf dist",
    "npx shx rm -rf dist", "npx concurrently 'rimraf dist' 'tsc -w'",
    "npm install rimraf", "yarn add rimraf del-cli", "npm uninstall rimraf", "npx eslint .", "npx shx cp a b",
    "yarn workspace web add rimraf", "corepack enable", "pnpm why rimraf",
    "pnpm with-env node -e 'const del = await sql`DELETE FROM t`; console.log(del)'",
])
def test_one_inside_the_project_or_that_deletes_nothing_is_not_asked(command):
    assert seen(bash(command)) == (None, [])


def test_npm_run_of_a_script_named_otherwise_is_left_to_the_package_script_reading(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"clean": "rimraf ~/x"}}), encoding="utf-8")
    v = evaluate("npm run clean", cwd=str(tmp_path), home=os.path.expanduser("~"), rules=RULES)
    assert v is not None and {"script.refused", "rm.outside"} <= {f.rule for f in v.findings}


@needs_helper
@pytest.mark.parametrize("command", [
    r"npx rimraf C:\Users\me\Documents", r"npx.cmd rimraf C:\Users\me\Documents", r"& npx rimraf $HOME\x",
    r".\node_modules\.bin\rimraf.cmd C:\Users\me\x", r"pnpm dlx del-cli C:\Users\me\x",
    r"npx -c 'rimraf ..\docs'", r"pnpm exec -c 'rimraf ..\docs'", r"npx --% rimraf ..\docs",
    r"npm --yes true exec rimraf ..\docs",
])
def test_in_powershell_too(command):
    assert seen(powershell(command)) == ("deny", ["rm.outside"])


@needs_helper
@pytest.mark.parametrize("command", [r"npx rimraf dist", r"npx rimraf .\dist", r"npm install rimraf"])
def test_in_powershell_one_inside_the_project_is_not_asked(command):
    assert seen(powershell(command)) == (None, [])
