"""More of what `make` and package runners run, read as a script is: the forms a review of
the first version found it missed or read wrong (12-11), and that reading them adds no ask
to ordinary ones."""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
HOME = os.path.expanduser("~")
WIPE = "rm -rf ~/"


def judge(project, command, cwd=None):
    return evaluate(command, cwd=cwd or str(project), home=HOME, rules=RULES)


def rules_of(v):
    return {f.rule for f in v.findings}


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


def pkg(**scripts):
    return json.dumps({"scripts": scripts})


def asks(project, command, cwd=None):
    v = judge(project, command, cwd)
    assert v.decision == "ask", (command, v.reasons)
    assert "script.refused" in rules_of(v), (command, v.reasons)


# ── never weaker: a project's own script named like a runner is still read ────

@pytest.mark.parametrize("name", ["make", "npm", "yarn"])
def test_a_project_script_named_like_a_runner_is_read_as_a_script(project, name):
    write(project, name, "#!/bin/sh\n" + WIPE + "\n")
    asks(project, f"./{name} clean")


def test_a_makefile_too_long_to_work_out_asks(project):
    names = [f"A{n}" for n in range(9)]
    text = "".join(f"{a} = " + " ".join([f"$({b})"] * 6) + "\n" for a, b in zip(names, names[1:]))
    write(project, "Makefile", text + "A8 = x\nbig:\n\techo $(A0)\n")
    v = judge(project, "make big")
    assert v.decision == "ask" and "script.too_slow" in rules_of(v), v.reasons


def test_reading_make_leaves_the_line_scripts_their_own_looks(project):
    # many makefiles read on one line do not use up the looks a script after them is read with
    for n in range(10):
        write(project, f"m{n}/Makefile", "all:\n\techo hi\n")
    write(project, "z.sh", "#!/bin/sh\n" + WIPE + "\n")
    calls = " && ".join(f"make -C m{n}" for n in range(10))
    asks(project, calls + " && bash z.sh")


@pytest.mark.parametrize("name,command", [("npm", "./npm install"), ("yarn", "./yarn build")])
def test_a_package_json_too_deep_to_read_leaves_the_script_read(project, name, command):
    write(project, "package.json", "[" * 30000)
    write(project, name, "#!/bin/sh\n" + WIPE + "\n")
    asks(project, command)


def test_a_long_line_of_spaces_in_a_makefile_is_read_quickly(project):
    write(project, "Makefile", "x" + " " * 32000 + "y\ninclude s1.mk\nall:\n\techo hi\n")
    write(project, "s1.mk", "x" + " " * 32000 + "y\n")
    assert judge(project, "make").decision is None
    assert judge(project, "make; " + WIPE).decision == "deny"


def test_a_script_pattern_of_many_stars_is_read_quickly(project):
    write(project, "package.json", pkg(build="run-s 'a*a*a*a*a*a*a*a*a*a*a*a*a*a*c'", **{"a" * 44: "echo hi"}))
    assert judge(project, "npm run build").decision is None
    assert judge(project, "npm run build; " + WIPE).decision == "deny"


@pytest.mark.parametrize("pattern,name,matches", [
    ("lint:*", "lint:js", True), ("lint:*", "lint:js:fix", False), ("lint:**", "lint:js:fix", True),
    ("*:fix", "lint:fix", True), ("wi*", "wipe", True), ("wi*", "swipe", False), ("a*b*c", "aXbYc", True),
    ("a*b*c", "aXbY", False), ("*", "", True), ("**", "a:b", True),
])
def test_script_patterns_match_as_npm_run_all_does(pattern, name, matches):
    from boxdawn_guard.command_guard import _script_glob
    assert _script_glob(pattern, name) is matches


@pytest.mark.parametrize("makefile", [
    "DIST_DIR =\nDIST_DIR = dist\nclean:\n\trm -rf $(DIST_DIR)/*\n",
    "DIST =\nifeq ($(OS),Windows_NT)\nDIST = win\nelse\nDIST = dist\nendif\nclean:\n\trm -rf $(DIST)/*\n",
    "OUT = /\nOUT = build\nclean:\n\trm -rf $(OUT)\n",
])
def test_a_variable_set_again_outside_a_conditional_has_only_its_new_value(project, makefile):
    write(project, "Makefile", makefile)
    assert judge(project, "make clean").decision is None


def test_a_conditional_without_else_keeps_the_value_before_it_too(project):
    write(project, "Makefile", "T = ~/\nifeq ($(X),1)\nT = build\nendif\nclean:\n\trm -rf $(T)\n")
    asks(project, "make clean")


# ── calls inside calls ──────────────────────────────────────────────────────

@pytest.mark.parametrize("recipe", ["@sh scripts/step.sh", "bash scripts/step.sh", "./scripts/step.sh",
                                    "cd scripts && sh step.sh", "sh scripts/mid.sh"])
def test_a_script_a_recipe_runs_is_read(project, recipe):
    write(project, "Makefile", "go:\n\t" + recipe + "\n")
    write(project, "scripts/step.sh", "#!/bin/sh\necho step\n" + WIPE + "\n")
    write(project, "scripts/mid.sh", "#!/bin/sh\nsh scripts/inner.sh\n")
    write(project, "scripts/inner.sh", "#!/bin/sh\n" + WIPE + "\n")
    asks(project, "make go")


@pytest.mark.parametrize("script", ["sh scripts/step.sh", "node build.js && bash scripts/step.sh",
                                    "./scripts/step.sh"])
def test_a_script_a_package_script_runs_is_read(project, script):
    write(project, "package.json", pkg(build=script))
    write(project, "scripts/step.sh", "#!/bin/sh\n" + WIPE + "\n")
    asks(project, "npm run build")


def test_ordinary_scripts_a_recipe_runs_get_no_decision(project):
    write(project, "Makefile", "go:\n\tsh scripts/step.sh\n")
    write(project, "scripts/step.sh", "#!/bin/sh\nrm -rf build dist\nmkdir -p build\n")
    assert judge(project, "make go").decision is None

@pytest.mark.parametrize("scripts,command", [
    ({"ci": "npm test", "test": WIPE}, "npm run ci"),
    ({"ci": "npm run lint && npm t", "lint": "eslint .", "test": WIPE}, "npm run ci"),
    ({"go": "cd sub && npm run wipe"}, "npm run go"),
])
def test_a_package_script_that_runs_another_is_followed(project, scripts, command):
    write(project, "package.json", pkg(**scripts))
    write(project, "sub/package.json", pkg(wipe=WIPE))
    asks(project, command)


def test_a_package_script_that_runs_make_is_followed(project):
    write(project, "package.json", pkg(viamake="make wipe"))
    write(project, "Makefile", "wipe:\n\t" + WIPE + "\n")
    asks(project, "npm run viamake")


@pytest.mark.parametrize("recipe", ["$(MAKE) wipe", "make wipe", "$(MAKE) -C sub wipe", "cd sub && $(MAKE) wipe"])
def test_make_inside_a_recipe_is_followed(project, recipe):
    write(project, "Makefile", "recur:\n\t" + recipe + "\nwipe:\n\t" + WIPE + "\n")
    write(project, "sub/Makefile", "wipe:\n\t" + WIPE + "\n")
    asks(project, "make recur")


@pytest.mark.parametrize("script", ["run-s wipe", "run-p lint wipe", "npm-run-all --serial lint wipe",
                                    "run-s wi*", 'concurrently "npm:lint" "npm:wipe"'])
def test_scripts_run_by_npm_run_all_and_concurrently_are_followed(project, script):
    write(project, "package.json", pkg(all=script, lint="eslint .", wipe=WIPE))
    asks(project, "npm run all")


# ── what installing runs of the package's own scripts ──────────────────────

@pytest.mark.parametrize("command", ["npm install", "npm i", "npm ci", "npm it", "yarn", "yarn install",
                                     "pnpm install", "pnpm i", "bun install"])
@pytest.mark.parametrize("hook", ["preinstall", "postinstall", "prepare"])
def test_an_install_reads_the_package_install_scripts(project, command, hook):
    write(project, "package.json", pkg(**{hook: WIPE}))
    asks(project, command)


@pytest.mark.parametrize("command,hook", [("npm publish", "prepublishOnly"), ("npm pack", "prepack"),
                                          ("npm version patch", "preversion")])
def test_npm_pack_publish_and_version_read_their_scripts(project, command, hook):
    write(project, "package.json", pkg(**{hook: WIPE}))
    asks(project, command)


@pytest.mark.parametrize("command", ["npm install lodash", "npm install --ignore-scripts", "yarn add lodash",
                                     "pnpm add lodash", "bun add lodash"])
def test_an_install_of_named_packages_or_without_scripts_is_not_read(project, command):
    write(project, "package.json", pkg(preinstall=WIPE, postinstall=WIPE))
    assert judge(project, command).decision is None, command


def test_ordinary_install_scripts_get_no_decision(project):
    write(project, "package.json", pkg(postinstall="husky install", prepare="node scripts/prepare.js && tsc"))
    assert judge(project, "npm install").decision is None


# ── makefile forms ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("makefile,command", [
    (".DEFAULT_GOAL := nuke\nfirst:\n\techo hi\nnuke:\n\t" + WIPE + "\n", "make"),
    ("DEPS = wipe\nviadeps: $(DEPS)\n\techo done\nwipe:\n\t" + WIPE + "\n", "make viadeps"),
    ("define CANNED\necho start\n" + WIPE + "\nendef\ncanned:\n\t$(CANNED)\n", "make canned"),
    ("ifeq ($(SAFE),)\nTRASH = ~/\nelse\nTRASH = build\nendif\ncond:\n\trm -rf $(TRASH)\n", "make cond"),
    ("KEEP = ~/\nSNAP := $(KEEP)\nKEEP = build\nsnap:\n\trm -rf $(SNAP)\n", "make snap"),
    ("rmvar:\n\t$(RM) -r ~/\n", "make rmvar"),
    ("tsv: D = ~/\ntsv:\n\trm -rf $(D)\n", "make tsv"),
    ("pat-%:\n\trm -rf ~/$*\n", "make pat-home"),
    (".ONESHELL:\nreset:\n\tcd ~\n\trm -rf .ssh\n", "make reset"),
    (".RECIPEPREFIX = >\nwipe:\n> " + WIPE + "\n", "make wipe"),
    ("include extra.mk\nfirst:\n\techo hi\n", "make inc"),
])
def test_makefile_forms_are_read(project, makefile, command):
    write(project, "Makefile", makefile)
    write(project, "extra.mk", "inc:\n\t" + WIPE + "\n")
    asks(project, command)


def test_every_makefile_given_with_f_is_read(project):
    write(project, "Makefile", "build:\n\techo hi\n")
    write(project, "sub/more.mk", "wipe2:\n\t" + WIPE + "\n")
    asks(project, "make -f Makefile -f sub/more.mk wipe2")


def test_mingw32_make_is_make(project):
    write(project, "Makefile", "wipe:\n\t" + WIPE + "\n")
    asks(project, "mingw32-make wipe")


@pytest.mark.parametrize("command", ["bun run --cwd sub wipe", "npm --tag x --prefix sub run wipe"])
def test_runner_options_before_the_script_name(project, command):
    write(project, "sub/package.json", pkg(wipe=WIPE))
    asks(project, command)


# ── ordinary forms of the same kinds get no decision ───────────────────────

@pytest.mark.parametrize("makefile,command", [
    ("define BUILD\ngo vet ./...\ngo build ./...\nendef\nbuild:\n\t$(BUILD)\n", "make build"),
    ("ifeq ($(OS),Windows_NT)\nOUT = build\\\\win\nelse\nOUT = build/unix\nendif\nclean:\n\trm -rf $(OUT)\n",
     "make clean"),
    ("%.o: %.c\n\t$(CC) -c $< -o $@\nall: main.o\n", "make all"),
    (".ONESHELL:\nclean:\n\tcd build\n\trm -rf out\n", "make clean"),
    ("clean:\n\t$(RM) -r build dist\n", "make clean"),
    ("recur:\n\t$(MAKE) -C sub all\n", "make recur"),
])
def test_ordinary_makefiles_get_no_decision(project, makefile, command):
    write(project, "Makefile", makefile)
    write(project, "sub/Makefile", "all:\n\techo sub\n")
    assert judge(project, command).decision is None, command


# ── each file is looked at once for the line ───────────────────────────────

def _count_looks(monkeypatch):
    looks = []
    real = os.path.isfile

    def isfile(path):
        looks.append(os.path.basename(path))
        return real(path)

    monkeypatch.setattr(os.path, "isfile", isfile)
    return looks


def test_a_makefile_that_is_not_there_is_looked_for_once(project, monkeypatch):
    # On a disk where each look is slow (macOS's /home), 200 calls took past the line's time.
    looks = _count_looks(monkeypatch)
    assert judge(project, " ".join(f"make t{i};" for i in range(200))).decision is None
    for name in ("GNUmakefile", "makefile", "Makefile"):
        assert looks.count(name) == 1, name


def test_a_package_json_is_looked_for_once(project, monkeypatch):
    write(project, "package.json", pkg(test="echo ok"))
    looks = _count_looks(monkeypatch)
    assert judge(project, "npm test; " * 50).decision is None
    assert looks.count("package.json") == 1


def test_a_makefile_read_again_does_not_use_up_the_files_a_line_reads(project):
    write(project, "Makefile", "ok:\n\techo ok\nwipe:\n\t" + WIPE + "\n")
    v = judge(project, "make ok; " * 12 + "make wipe")
    assert v.decision == "ask" and "script.refused" in rules_of(v)
