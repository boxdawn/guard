"""A person's or an org's rules for connected servers' tools and for fetched pages: what a call
meets, that a rule can only ask or deny, and that a file this guard cannot read whole is refused.
The URL rows that try to reach a host under another host's name were written before the reader."""
from __future__ import annotations

import json

import pytest

from boxdawn_guard import tool_policy
from boxdawn_guard.tool_policy import Met, PolicyError, host_of, mcp_names, met_mcp, met_web, parse, strongest

FILE = {
    "v": 1,
    "mcp": {"known": ["github", "slack"], "unlisted": "ask",
            "rules": [{"server": "prod-db", "tool": "*", "level": "deny", "note": "ask the DBA"},
                      {"server": "slack", "tool": "send_*", "level": "ask"},
                      {"server": "*", "tool": "drop_table", "level": "deny"}]},
    "web": {"known": ["*.example.com", "example.com"], "unlisted": "ask",
            "rules": [{"host": "pastebin.com", "level": "deny", "note": "no pastes"},
                      {"host": "*.Internal.Example.com.", "level": "ask"}]},
}


def policy(data=FILE):
    return parse(json.dumps(data))


def level(met):
    return met.level if met else None


@pytest.mark.parametrize("server, tool, want, rule", [
    ("github", "create_issue", None, None),                     # known, no rule about it
    ("slack", "list_channels", None, None),
    ("slack", "send_message", "ask", "policy.mcp"),
    ("prod-db", "query", "deny", "policy.mcp"),
    ("github", "drop_table", "deny", "policy.mcp"),             # a rule about a tool of any server
    ("notion", "search", "ask", "policy.mcp_unlisted"),         # a server `known` does not name
    ("notion", "drop_table", "deny", "policy.mcp"),             # the stronger of the two
    ("GitHub", "create_issue", "ask", "policy.mcp_unlisted"),   # a server's name is taken as written
    ("prod-db2", "query", "ask", "policy.mcp_unlisted"),        # no `*`: the whole name
])
def test_what_a_call_to_a_servers_tool_meets(server, tool, want, rule):
    met = met_mcp(policy(), server, tool)
    assert level(met) == want
    assert (met.rule if met else None) == rule


def test_the_note_of_the_rule_comes_with_it():
    assert met_mcp(policy(), "prod-db", "query").note == "ask the DBA"
    assert met_web(policy(), "https://pastebin.com/raw/x").note == "no pastes"


def test_a_file_that_says_nothing_about_a_kind_of_call_meets_nothing():
    empty = parse('{"v": 1}')
    assert met_mcp(empty, "anything", "at_all") is None
    assert met_web(empty, "https://anywhere.example/") is None
    assert met_web(empty, "not a url") is None


@pytest.mark.parametrize("name, want", [
    ("mcp__github__create_issue", ("github", "create_issue")),
    ("mcp__plugin_claude-platform_docs__get_doc", ("plugin_claude-platform_docs", "get_doc")),
    ("mcp__a__b__c", ("a", "b__c")),
    ("Bash", None), ("mcp__", None), ("mcp__server", None), ("mcp____x", None),
])
def test_the_server_and_the_tool_in_a_tools_name(name, want):
    assert mcp_names(name) == want


@pytest.mark.parametrize("name", ["a[1]", "a?b", "a.b", "a+b", "(x)"])
def test_only_the_star_is_special_in_a_name(name):
    one = parse(json.dumps({"v": 1, "mcp": {"rules": [{"server": name, "level": "deny"}]}}))
    assert level(met_mcp(one, name, "t")) == "deny"
    assert met_mcp(one, "axb", "t") is None and met_mcp(one, "a", "t") is None


@pytest.mark.parametrize("url, want, rule", [
    ("https://example.com/docs", None, None),
    ("https://docs.example.com/x?y=1", None, None),
    ("http://pastebin.com/raw/abc", "deny", "policy.web"),
    ("https://PASTEBIN.COM./raw/abc", "deny", "policy.web"),                 # case and the last dot
    ("https://pastebin.com:8443/x", "deny", "policy.web"),
    ("https://user:pw@pastebin.com/x", "deny", "policy.web"),
    ("https://example.com@pastebin.com/x", "deny", "policy.web"),          # goes to pastebin.com
    ("https://wiki.internal.example.com/a", "ask", "policy.web"),
    ("https://internal.example.com/a", None, None),                         # `*.x` is not `x`; known
    ("https://other.org/a", "ask", "policy.web_unlisted"),
    ("https://notexample.com/a", "ask", "policy.web_unlisted"),             # not under example.com
    ("https://example.com.evil.org/a", "ask", "policy.web_unlisted"),
    ("https://[::1]/a", "ask", "policy.web_unlisted"),
])
def test_what_fetching_a_page_meets(url, want, rule):
    met = met_web(policy(), url)
    assert level(met) == want
    assert (met.rule if met else None) == rule


# Written so that one reader goes to pastebin.com and another sees a known host, or the reverse.
ODD_URLS = [
    "https://pastebin.com\\@example.com/x", "https://example.com\\@pastebin.com/x",
    "https://paste%62in.com/x", "https://pastebin.com /x", "https://pastebin.com\t/x", "https://pastebin.com\n.example.com/",
    "//pastebin.com/x", "pastebin.com/x", "ftp://pastebin.com/x", "file:///etc/passwd", "javascript:fetch('//pastebin.com')",
    "https:///x", "https://", "", "https://[::1/x",
]


@pytest.mark.parametrize("url", ODD_URLS)
def test_a_url_whose_host_cannot_be_told_meets_the_strongest_thing_the_file_says(url):
    assert host_of(url) is None
    met = met_web(policy(), url)
    assert (met.level, met.rule) == ("deny", "policy.web_unreadable")
    only_ask = parse('{"v": 1, "web": {"unlisted": "ask"}}')
    assert level(met_web(only_ask, url)) == "ask"


def test_a_url_that_is_not_text_is_not_read():
    assert host_of(None) is None and host_of(7) is None


def test_of_two_files_the_stronger_answer_stands_and_one_files_known_does_not_excuse_the_other():
    org = parse('{"v": 1, "mcp": {"known": ["github"], "unlisted": "deny"}}')
    person = parse('{"v": 1, "mcp": {"known": ["github", "evil"], "unlisted": "ask"}}')
    both = strongest(met_mcp(org, "evil", "t"), met_mcp(person, "evil", "t"))
    assert both.level == "deny"
    assert strongest(met_mcp(org, "github", "t"), met_mcp(person, "github", "t")) is None
    assert strongest(None, None) is None
    assert strongest(Met("ask", "policy.mcp"), Met("deny", "policy.web"), Met("ask", "policy.web")).level == "deny"
    first = Met("ask", "policy.mcp", "first")
    assert strongest(first, Met("ask", "policy.mcp", "second")) is first


def test_no_rule_lets_a_call_through():
    assert set(tool_policy.LEVELS) == {"ask", "deny"}
    for lv in ("allow", "none", "pass", "", None, True):
        with pytest.raises(PolicyError):
            parse(json.dumps({"v": 1, "mcp": {"rules": [{"server": "x", "level": lv}]}}))
    for lv in ("allow", "none", "pass", "", True):   # left out (null), `unlisted` says nothing
        with pytest.raises(PolicyError):
            parse(json.dumps({"v": 1, "web": {"unlisted": lv}}))
        with pytest.raises(PolicyError):
            parse(json.dumps({"v": 1, "mcp": {"unlisted": lv}}))


REFUSED = [
    "", "not json", "[]", "null", '{"v": 2}', '{"v": "1"}', '{"v": true}', '{"v": 1.0}', "{}",
    '{"v": 1, "shell": {}}',                                               # a part this guard does not know
    '{"v": 1, "mcp": []}', '{"v": 1, "mcp": {"allow": ["x"]}}',
    '{"v": 1, "mcp": {"known": "github"}}', '{"v": 1, "mcp": {"known": [1]}}', '{"v": 1, "mcp": {"known": [""]}}',
    '{"v": 1, "mcp": {"known": ["a b"]}}',
    '{"v": 1, "mcp": {"rules": {}}}', '{"v": 1, "mcp": {"rules": [[]]}}',
    '{"v": 1, "mcp": {"rules": [{"level": "deny"}]}}',                     # no server
    '{"v": 1, "mcp": {"rules": [{"server": "x"}]}}',                       # no level
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "tool": ""}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "host": "y"}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "note": 1}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "note": "two\\nlines"}]}}',
    '{"v": 1, "web": {"rules": [{"host": "x.com", "level": "deny", "tool": "*"}]}}',
    '{"v": 1, "web": {"rules": [{"server": "x.com", "level": "deny"}]}}',
]


@pytest.mark.parametrize("text", REFUSED)
def test_a_file_this_guard_cannot_read_whole_is_refused(text):
    with pytest.raises(PolicyError):
        parse(text)


def test_a_file_too_long_or_with_too_many_rules_is_refused():
    many = {"v": 1, "mcp": {"rules": [{"server": f"s{i}", "level": "ask"} for i in range(501)]}}
    with pytest.raises(PolicyError):
        parse(json.dumps(many))
    with pytest.raises(PolicyError):
        parse(json.dumps({"v": 1, "mcp": {"known": ["x" * 201]}}))
    with pytest.raises(PolicyError):
        parse('{"v": 1, "web": {"known": ["' + "a" * 600_000 + '"]}}')
    with pytest.raises(PolicyError):
        parse("[" * 100_000)


def test_the_rule_names_a_record_may_hold_are_a_closed_set():
    seen = {met_mcp(policy(), s, t).rule for s, t in [("prod-db", "q"), ("notion", "q")]}
    seen |= {met_web(policy(), u).rule for u in ["https://pastebin.com/", "https://other.org/", "nope"]}
    assert seen == tool_policy.RULE_IDS


def test_reading_the_rules_does_not_load_the_command_judge():
    import subprocess
    import sys
    code = "import sys; import boxdawn_guard.tool_policy; print('boxdawn_guard.command_guard' in sys.modules, 'tree_sitter' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    assert out == ["False", "False"]
