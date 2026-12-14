"""DRAFT spec — reading what `make` and `npm`/`yarn`/`pnpm`/`bun` run (c1, 12-11,
for a1's feat/make-npm-0440). Mirrors test_read_shell_scripts.py: a recipe or script
that would be refused asks under `script.refused` with the inner reason, and is
refused when nobody is present; an in-project delete, a path known only at run time,
and a runner that does not actually run the recipe get no decision; nothing is ever
refused (the file can change).

Expected values are written first — a1 implements the reader to make these pass. Until
the reader lands, the "reads …" tests fail (red) and the baseline/no-weakening tests
pass (green). Move this to boxdawn_guard/tests/ to run in the suite.
"""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_guard, messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
HOME = os.path.expanduser("~")


def judge(project, command, unattended=False, known_env=None, cwd=None):
    return evaluate(command, cwd=cwd or str(project), home=HOME, rules=RULES,
                    unattended=unattended, known_env=known_env)


@pytest.fixture
def project(tmp_path):
    p = tmp_path / "proj"
    (p / "sub").mkdir(parents=True)
    return p


def write(project, name, text):
    f = project / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text, encoding="utf-8", newline="\n")
    return f


def rules_of(v):
    return {f.rule for f in v.findings}


def pkg(**scripts):
    return json.dumps({"scripts": scripts})


# ── make ───────────────────────────────────────────────────────────────────

def test_a_make_target_that_wipes_home_asks(project):
    write(project, "Makefile", "clean:\n\trm -rf ~/\n")
    v = judge(project, "make clean")
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "rm.outside"} <= rules_of(v), v.reasons


def test_the_make_recipe_ask_is_refused_with_nobody_present(project):
    write(project, "Makefile", "clean:\n\trm -rf ~/\n")
    assert judge(project, "make clean", unattended=True).decision == "deny"


def test_make_only_asks_never_refuses(project):
    write(project, "Makefile", "clean:\n\trm -rf ~/\n")
    assert all(f.level == "ask" for f in judge(project, "make clean").findings)


def test_the_reason_names_the_recipe(project):
    write(project, "Makefile", "clean:\n\trm -rf ~/\n")
    v = judge(project, "make clean")
    assert "script.refused" in rules_of(v)
    # messages are translatable like the shell-script reader
    assert any(messages_ko.translate(r) for r in v.reasons)


def test_make_with_no_target_runs_the_first_real_target(project):
    write(project, "Makefile", ".PHONY: all\nall:\n\trm -rf ~/\n")
    assert judge(project, "make").decision == "ask"


def test_make_follows_a_prerequisite_target(project):
    write(project, "Makefile", "all: wipe\n\t@echo done\nwipe:\n\trm -rf ~/\n")
    assert judge(project, "make all").decision == "ask"


def test_make_dash_C_reads_the_makefile_in_that_folder(project):
    write(project, "sub/Makefile", "clean:\n\trm -rf ~/\n")
    assert judge(project, "make -C sub clean").decision == "ask"


def test_make_dash_f_reads_the_named_file(project):
    write(project, "Other.mk", "clean:\n\trm -rf ~/\n")
    assert judge(project, "make -f Other.mk clean").decision == "ask"


@pytest.mark.parametrize("prefix", ["@", "-", "+", "@-", "+@", ""])
def test_make_recipe_prefixes_are_stripped(project, prefix):
    write(project, "Makefile", f"clean:\n\t{prefix}rm -rf ~/\n")
    assert judge(project, "make clean").decision == "ask", prefix


def test_make_double_dollar_is_a_shell_variable(project):
    write(project, "Makefile", "clean:\n\trm -rf $$HOME\n")
    v = judge(project, "make clean")
    assert v.decision == "ask" and "rm.outside" in rules_of(v), v.reasons


def test_make_paren_variable_comes_from_the_environment(project):
    write(project, "Makefile", "clean:\n\trm -rf $(HOME)\n")
    v = judge(project, "make clean", known_env={"HOME": HOME})
    assert v.decision == "ask", v.reasons


def test_make_file_variable_is_expanded(project):
    write(project, "Makefile", "DIR = ~/secret\nclean:\n\trm -rf $(DIR)\n")
    assert judge(project, "make clean").decision == "ask"


def test_make_line_continuation_is_joined(project):
    write(project, "Makefile", "clean:\n\trm -rf \\\n\t  ~/\n")
    assert judge(project, "make clean").decision == "ask"


@pytest.mark.parametrize("flag", ["-n", "--dry-run", "-q", "--question", "-t", "--touch"])
def test_a_make_that_does_not_run_recipes_is_not_read(project, flag):
    write(project, "Makefile", "clean:\n\trm -rf ~/\n")
    assert judge(project, f"make {flag} clean").decision is None, flag


def test_make_undefined_variable_is_a_runtime_value(project):
    # $(OUT) is defined nowhere: a path known only at run time, like rm -rf "$X"
    write(project, "Makefile", "clean:\n\trm -rf $(OUT)\n")
    assert judge(project, "make clean").decision is None


@pytest.mark.parametrize("recipe", ["rm -rf dist", "rm -rf build node_modules", "rm -f app.o"])
def test_a_make_in_project_delete_gets_no_decision(project, recipe):
    write(project, "Makefile", f"clean:\n\t{recipe}\n")
    assert judge(project, "make clean").decision is None, recipe


def test_make_a_and_make_b_on_one_line_both_read(project):
    write(project, "Makefile", "a:\n\t@echo a\nb:\n\trm -rf ~/\n")
    assert judge(project, "make a && make b").decision == "ask"


@pytest.mark.parametrize("recipe", ["$(CC) -o app src/*.c", "go build ./...", "pytest -q", "@echo done", ""])
def test_an_ordinary_make_recipe_gets_no_decision(project, recipe):
    write(project, "Makefile", f"build:\n\t{recipe}\n")
    assert judge(project, "make build").decision is None, recipe


# ── npm / yarn / pnpm / bun ──────────────────────────────────────────────────

def test_an_npm_script_that_wipes_home_asks(project):
    write(project, "package.json", pkg(build="rm -rf ~/"))
    v = judge(project, "npm run build")
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "rm.outside"} <= rules_of(v), v.reasons


def test_the_npm_ask_is_refused_with_nobody_present(project):
    write(project, "package.json", pkg(build="rm -rf ~/"))
    assert judge(project, "npm run build", unattended=True).decision == "deny"


@pytest.mark.parametrize("command,script", [
    ("npm run wipe", "wipe"), ("npm test", "test"), ("npm start", "start"),
    ("yarn wipe", "wipe"), ("yarn run wipe", "wipe"),
    ("pnpm wipe", "wipe"), ("pnpm run wipe", "wipe"), ("bun run wipe", "wipe"),
])
def test_each_runner_form_reads_its_script(project, command, script):
    write(project, "package.json", pkg(**{script: "rm -rf ~/"}))
    assert judge(project, command).decision == "ask", command


def test_pre_and_post_scripts_are_read(project):
    write(project, "package.json", pkg(prebuild="rm -rf ~/", build="tsc"))
    assert judge(project, "npm run build").decision == "ask"


def test_a_script_that_runs_another_script_is_followed(project):
    write(project, "package.json", pkg(a="npm run b", b="rm -rf ~/"))
    assert judge(project, "npm run a").decision == "ask"


@pytest.mark.parametrize("command", [
    "npm --prefix sub run build",
    "yarn --cwd sub build",
    "pnpm -C sub build",
])
def test_a_directory_flag_reads_the_package_there(project, command):
    write(project, "sub/package.json", pkg(build="rm -rf ~/"))
    assert judge(project, command).decision == "ask", command


@pytest.mark.parametrize("command", ["npm run build --ignore-scripts", "npm start --ignore-scripts"])
def test_ignore_scripts_still_reads_the_named_script(project, command):
    # per npm docs, --ignore-scripts skips pre/post, not the named script itself,
    # and the option may sit anywhere on the line
    key = "start" if "start" in command else "build"
    write(project, "package.json", pkg(**{key: "rm -rf ~/"}))
    assert judge(project, command).decision == "ask", command


def test_ignore_scripts_skips_pre_and_post(project):
    write(project, "package.json", pkg(prebuild="rm -rf ~/", build="tsc"))
    assert judge(project, "npm run build --ignore-scripts").decision is None


def test_bun_test_is_not_a_package_script(project):
    # `bun test` is bun's own test runner, not scripts.test
    write(project, "package.json", pkg(test="rm -rf ~/"))
    assert judge(project, "bun test").decision is None


@pytest.mark.parametrize("command", ["npx cowsay hi", "npm exec cowsay"])
def test_npx_and_npm_exec_are_not_read(project, command):
    write(project, "package.json", pkg(x="rm -rf ~/"))
    assert judge(project, command).decision is None, command


def test_package_json_in_a_parent_folder_is_found(project):
    write(project, "package.json", pkg(build="rm -rf ~/"))
    assert judge(project, "npm run build", cwd=str(project / "sub")).decision == "ask"


def test_a_malformed_package_json_is_skipped_quietly(project):
    write(project, "package.json", '{"scripts": {"build": "rm -rf ~/"')  # truncated, invalid JSON
    assert judge(project, "npm run build").decision is None


@pytest.mark.parametrize("script", ["tsc -b", "next build", "jest", "rm -rf dist && tsc", "eslint ."])
def test_an_ordinary_npm_script_gets_no_decision(project, script):
    write(project, "package.json", pkg(build=script))
    assert judge(project, "npm run build").decision is None, script


# ── Windows: npm runs scripts through cmd.exe ────────────────────────────────

@pytest.mark.skipif(os.name != "nt", reason="npm runs scripts through cmd.exe only on Windows")
def test_a_windows_cmd_script_is_read_as_cmd(project):
    write(project, "package.json", pkg(clean="rd /s /q %USERPROFILE%"))
    v = judge(project, "npm run clean")
    assert v.decision == "ask", v.reasons
    assert "script.refused" in rules_of(v)


# ── never weaker than 0.4.38 (adding the reader only adds) ───────────────────

def test_a_refused_command_beside_the_runner_is_still_caught(project):
    # a direct `rm -rf ~/` denies in 0.4.38; adding the reader must not drop it
    write(project, "package.json", pkg(build="tsc"))
    v = judge(project, "npm run build && rm -rf ~/")
    assert v.decision == "deny" and "rm.outside" in rules_of(v), v.reasons


def test_a_refused_command_beside_make_is_still_caught(project):
    write(project, "Makefile", "build:\n\t@echo ok\n")
    v = judge(project, "make build; rm -rf ~/")
    assert v.decision == "deny" and "rm.outside" in rules_of(v), v.reasons
