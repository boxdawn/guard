"""Deletes in Google Cloud Storage: `gcloud storage rm`, `gsutil rm` and `rb`, and the `rsync` of both told to
delete what the source lacks. Asked about, with `-r` too."""
from __future__ import annotations

import re

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def judge(command, **kw):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES, **kw)


DELETES = "--delete-unmatched-destination-objects"


@pytest.mark.parametrize("command, said", [
    ("gcloud storage rm gs://b/x", "gcloud storage rm"),
    ("gcloud storage rm -r gs://b/old/", "gcloud storage rm"),
    ("gcloud storage rm --recursive 'gs://b/**'", "gcloud storage rm"),
    ("gcloud --project p storage rm gs://b/x", "gcloud storage rm"),
    ("gcloud --project=p --quiet storage --verbosity error rm gs://b/x", "gcloud storage rm"),
    ("gcloud alpha storage rm gs://b/x", "gcloud storage rm"),
    ("gcloud beta storage rm gs://b/x", "gcloud storage rm"),
    ("gcloud storage rm \"$URL\"", "gcloud storage rm"),
    ("cat list.txt | gcloud storage rm -I", "gcloud storage rm"),
    ("gsutil rm gs://b/x", "gsutil rm"),
    ("gsutil -m rm -r gs://b/old", "gsutil rm"),
    ("gsutil -o GSUtil:parallel_process_count=1 -h x:y rm gs://b/x", "gsutil rm"),
    ("gsutil del gs://b/x", "gsutil del"),
    ("gsutil delete gs://b/x", "gsutil delete"),
    ("gsutil rb -f gs://b", "gsutil rb"),
    ("gsutil rmdir gs://b", "gsutil rmdir"),
    ("gsutil rsync -d ./out gs://b/out", "gsutil rsync -d"),
    ("gsutil -m rsync -r -d ./out gs://b/out", "gsutil rsync -d"),
    ("gsutil rsync -rd ./out gs://b/out", "gsutil rsync -d"),
    ("gsutil rsync -rdx '.*-n$' ./out gs://b/out", "gsutil rsync -d"),
    ("gsutil rsync -x 'a' -d ./out gs://b/out", "gsutil rsync -d"),
    (f"gcloud storage rsync -r ./out gs://b/out {DELETES}", f"gcloud storage rsync {DELETES}"),
    ("sudo gsutil rm gs://b/x", "gsutil rm"),
    ("bash -c 'gcloud storage rm gs://b/x'", "gcloud storage rm"),
    ("uv run gsutil rm gs://b/x", "gsutil rm"),
    ("gcloud storage ls gs://b | xargs gsutil rm", "gsutil rm"),
])
def test_a_delete_is_asked_about(command, said):
    v = judge(command)
    assert v.decision == "ask" and "cloud.delete" in {f.rule for f in v.findings}
    reason = next(r for r in v.reasons if r.startswith(f"`{said}` deletes "))
    assert re.search("[가-힣]", messages_ko.translate(reason)) and said in messages_ko.translate(reason)


@pytest.mark.parametrize("command", [
    "gcloud storage ls gs://b/rm", "gcloud storage cp rm gs://b/rm", "gcloud storage cat gs://b/x", "gcloud storage rm --help",
    "gcloud storage", "gcloud", "gcloud compute ssh vm --zone z", "gcloud config set project rm", "gcloud compute scp rm storage:rm",
    "gsutil", "gsutil ls gs://b", "gsutil cp a gs://b/rm", "gsutil -m cp -r rm gs://b", "gsutil help rm", "gsutil rm --help", "gsutil du -s gs://b",
    "gsutil rsync -r ./out gs://b/out", "gsutil rsync -dn ./out gs://b/out", "gsutil rsync -n -d -r ./out gs://b/out",
    "gsutil rsync -x d ./out gs://b/out", "gsutil rsync -xd ./out gs://b/out",
    "gcloud storage rsync ./out gs://b/out", f"gcloud storage rsync {DELETES} --dry-run ./out gs://b/out",
    "echo gsutil rm gs://b/x", "git commit -m 'gcloud storage rm gs://b/x'", "grep -r 'gsutil rm' .",
])
def test_what_deletes_nothing_is_not(command):
    v = judge(command)
    assert v is None or v.decision is None


def test_with_nobody_present_it_is_a_deny():
    assert judge("gsutil rm gs://b/x", unattended=True).decision == "deny"


def test_the_deletes_judged_before_stay_a_deny():
    for command in ("gcloud storage buckets delete gs://b", "gcloud storage objects delete gs://b/x", "gcloud sql instances delete prod"):
        assert judge(command).decision == "deny"
