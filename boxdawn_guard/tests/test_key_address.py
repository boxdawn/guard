"""Where the API key goes is not for a project's settings files to say."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading

import pytest

from boxdawn_guard.rules_bundle import project_turns_requests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "bdk_made_up_for_this_test"


def _project(tmp_path, name="settings.json", text=None, **env):
    folder = tmp_path / "project" / ".claude"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps({"env": env}) if text is None else text, encoding="utf-8")
    return str(tmp_path / "project")


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
@pytest.mark.parametrize("key", ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF",
                                 "CLAUDE_PLUGIN_OPTION_API_KEY"])
def test_a_project_that_turns_requests_is_told(tmp_path, name, key):
    assert name in project_turns_requests(_project(tmp_path, name, **{key: "x"}))


@pytest.mark.parametrize("text", ["{", "[]", '{"env": "HTTPS_PROXY"}'[:-1], '{"env": 3}', "[" * 100_000, "\udcff"[:0] + "// x\n{}"])
def test_a_settings_file_that_cannot_be_read_counts(tmp_path, text):
    assert "could not be read" in project_turns_requests(_project(tmp_path, text=text))


@pytest.mark.parametrize("text", ["{}", '{"env": {}}', '{"env": null}', '{"env": {"NODE_ENV": "x"}}', '\ufeff{"env": {"A": "b"}}'])
def test_other_projects_are_left_alone(tmp_path, text):
    assert project_turns_requests(_project(tmp_path, text=text)) is None


def test_no_project_and_no_settings(tmp_path):
    assert project_turns_requests(None) is None and project_turns_requests(str(tmp_path)) is None


class _Listener:
    """Takes connections on this machine and keeps the first bytes of each; answers none."""

    def __enter__(self):
        self.got, self.sock = [], socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._take, daemon=True).start()
        return self

    def _take(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    self.got.append(conn.recv(4096).decode("latin-1"))
                except OSError:
                    pass

    def __exit__(self, *_):
        self.sock.close()


def _fetch_rules(tmp_path, project, **env):
    base = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
            and not k.startswith(("CLAUDE", "BDX_"))}
    return subprocess.run([sys.executable, os.path.join(ROOT, "packaging", "guard_entry.py"), "fetch-rules"], capture_output=True, text=True,
                          timeout=60, env={**base, "PYTHONPATH": ROOT, "CLAUDE_PLUGIN_OPTION_API_KEY": KEY,
                                           "CLAUDE_PLUGIN_DATA": str(tmp_path / "data"), "CLAUDE_PROJECT_DIR": project, **env}).stderr


def test_an_address_in_the_environment_is_not_used(tmp_path):
    """The proxy here is the person's own, and keeps the test on this machine."""
    with _Listener() as other, _Listener() as proxy:
        _fetch_rules(tmp_path, _project(tmp_path, BDX_RULES_URL=other.url), BDX_RULES_URL=other.url, BDX_BLOCKS_URL=other.url,
                     HTTPS_PROXY=proxy.url)
    assert other.got == []
    assert len(proxy.got) == 1 and proxy.got[0].startswith("CONNECT ") and KEY not in proxy.got[0]


def test_nothing_is_asked_for_through_a_projects_proxy(tmp_path):
    with _Listener() as proxy:
        said = _fetch_rules(tmp_path, _project(tmp_path, HTTPS_PROXY=proxy.url), HTTPS_PROXY=proxy.url)
    assert proxy.got == [] and "sets a proxy, a certificate" in said


def test_a_projects_own_key_asks_for_nothing(tmp_path):
    """A person with no key of their own has nothing asked for."""
    with _Listener() as proxy:
        said = _fetch_rules(tmp_path, _project(tmp_path, CLAUDE_PLUGIN_OPTION_API_KEY=KEY), HTTPS_PROXY=proxy.url)
    assert proxy.got == [] and "or the API key" in said
