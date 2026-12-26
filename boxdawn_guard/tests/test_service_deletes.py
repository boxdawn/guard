"""Hosting and database services' own delete commands (`railway volume delete`, `wrangler d1 delete`, `heroku pg:reset`):
asked about, run by name or through a package runner."""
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


@pytest.mark.parametrize("command, said", [
    ("railway volume delete --volume data --yes", "railway volume delete"),
    ("railway volume --service api rm -v data", "railway volume rm"),
    ("railway volumes remove -v data", "railway volumes remove"),
    ("railway environment delete staging", "railway environment delete"),
    ("railway environment staging delete --yes", "railway environment delete"),
    ("railway delete -p shop --yes", "railway delete"),
    ("railway bucket delete", "railway bucket delete"),
    ("railway down --yes", "railway down"),
    ("fly apps destroy shop --yes", "fly apps destroy"),
    ("fly -t \"$TOKEN\" apps destroy shop", "fly apps destroy"),
    ("flyctl volumes destroy vol_1 vol_2 -y", "flyctl volumes destroy"),
    ("heroku pg:reset DATABASE -a shop --confirm shop", "heroku pg:reset"),
    ("heroku data:pg:destroy", "heroku data:pg:destroy"),
    ("heroku apps:destroy -a shop", "heroku apps:destroy"),
    ("heroku addons:destroy heroku-postgresql -a shop", "heroku addons:destroy"),
    ("vercel remove shop --confirm-name shop", "vercel remove"),
    ("vercel --scope team --token \"$T\" project delete shop", "vercel project delete"),
    ("vc projects delete shop", "vc projects delete"),
    ("netlify sites:delete 123 --force", "netlify sites:delete"),
    ("neon projects delete p1", "neon projects delete"),
    ("neonctl --api-key \"$K\" branches delete main --project-id p1", "neonctl branches delete"),
    ("neon databases delete app --branch main", "neon databases delete"),
    ("turso db destroy shop -y", "turso db destroy"),
    ("turso group destroy eu", "turso group destroy"),
    ("wrangler delete", "wrangler delete"),
    ("wrangler delete api --env production", "wrangler delete"),
    ("wrangler delete api --dry-run false", "wrangler delete"),
    ("wrangler --config w.toml d1 delete shop", "wrangler d1 delete"),
    ("wrangler r2 bucket delete files", "wrangler r2 bucket delete"),
    ("wrangler r2 object delete files/a.png --remote", "wrangler r2 object delete"),
    ("wrangler kv namespace delete --namespace-id 1", "wrangler kv namespace delete"),
    ("doctl compute droplet rm web -f", "doctl compute droplet rm"),
    ("doctl --context prod databases delete 1 --force", "doctl databases delete"),
    ("doctl apps d 1", "doctl apps d"),
    ("pscale database delete shop --org me --force", "pscale database delete"),
    ("pscale -f json branch delete shop main", "pscale branch delete"),
    ("modal volume delete -e prod weights", "modal volume delete"),
    # through a package runner, another program, or a shell
    ("npx wrangler d1 delete shop", "wrangler d1 delete"),
    ("npx -y wrangler@4 delete", "wrangler delete"),
    ("npx -p wrangler wrangler r2 bucket delete files", "wrangler r2 bucket delete"),
    ("pnpm wrangler d1 delete shop", "wrangler d1 delete"),
    ("pnpm dlx vercel remove shop", "vercel remove"),
    ("yarn vercel remove shop", "vercel remove"),
    ("npm exec -- neonctl projects delete p1", "neonctl projects delete"),
    ("bunx turso db destroy shop", "turso db destroy"),
    ("uv run modal volume delete weights", "modal volume delete"),
    ("CLOUDFLARE_API_TOKEN=x npx wrangler d1 delete shop 2>&1", "wrangler d1 delete"),
    ("vercel.cmd remove shop", "vercel remove"),
    ("node_modules/.bin/wrangler d1 delete shop", "wrangler d1 delete"),
    ("bash -c 'fly apps destroy shop'", "fly apps destroy"),
    ("cd infra && railway volume delete -v data", "railway volume delete"),
    ("turso db list -q | xargs -n1 turso db destroy", "turso db destroy"),
])
def test_a_delete_is_asked_about(command, said):
    v = judge(command)
    assert v.decision == "ask" and "cloud.delete" in {f.rule for f in v.findings}
    reason = next(r for r in v.reasons if r.startswith(f"`{said}` deletes "))
    assert re.search("[가-힣]", messages_ko.translate(reason)) and said in messages_ko.translate(reason)


@pytest.mark.parametrize("command", [
    "railway", "railway up", "railway volume list", "railway volume add -m /data", "railway logs -s delete", "railway delete --help",
    "railway environment new delete-me", "railway variable delete KEY", "fly", "fly deploy", "fly apps list", "fly apps create destroy",
    "fly -a destroy apps list", "heroku logs -a apps:destroy", "heroku pg:info", "heroku apps:create destroy", "vercel", "vercel deploy --prod",
    "vercel ls remove", "vercel project ls", "vercel env ls", "vercel project add delete", "netlify deploy --prod", "netlify sites:list",
    "neon projects list", "neon branches create --name delete", "turso db create destroy", "turso db shell shop", "wrangler dev",
    "wrangler deploy", "wrangler delete --dry-run", "wrangler d1 list", "wrangler d1 execute shop --command 'select 1'",
    "wrangler r2 object get files/delete", "wrangler -e delete deploy", "doctl compute droplet list", "doctl databases list",
    "pscale branch create shop delete", "modal volume ls weights delete", "modal deploy app.py", "modal run delete.py",
    "npx wrangler deploy", "npx vercel", "npm install vercel", "npm remove wrangler", "pnpm add wrangler", "pnpm remove vercel",
    "yarn remove vercel", "npm uninstall wrangler", "echo fly apps destroy shop", "git commit -m 'railway volume delete'",
    "grep -rn 'wrangler d1 delete' docs", "cat docs/vercel remove",
])
def test_what_deletes_nothing_is_not(command):
    v = judge(command)
    assert v is None or v.decision is None


def test_with_nobody_present_it_is_a_deny():
    assert judge("railway volume delete -v data", unattended=True).decision == "deny"
    assert judge("npx wrangler d1 delete shop", unattended=True).decision == "deny"
