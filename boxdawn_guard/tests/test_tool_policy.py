"""A person's or an org's rules for connected servers' tools and for fetched pages: what a call
meets, that a rule can only ask or deny, and that a file this guard cannot read whole is refused.
The URL rows that try to reach a host under another host's name were written before the reader."""
from __future__ import annotations

import json

import pytest

from boxdawn_guard import tool_policy
from boxdawn_guard.tool_policy import Met, PolicyError, host_of, mcp_splits, met_mcp, met_mcp_name, met_web, parse, strongest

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
    ("mcp__github__create_issue", [("github", "create_issue")]),
    ("mcp__plugin_claude-platform_docs__get_doc", [("plugin_claude-platform_docs", "get_doc")]),
    ("mcp__a__b__c", [("a", "b__c"), ("a__b", "c")]),
    ("Bash", []), ("mcp__", []), ("mcp__server", []), ("mcp____x", []), ("mcp__x__", []), (None, []), (7, []),
])
def test_every_server_and_tool_a_tools_name_may_stand_for(name, want):
    assert mcp_splits(name) == want


def test_a_name_that_can_be_cut_two_ways_meets_the_strongest_of_both():
    # Server `github__evil` must not pass as the known server `github`.
    assert met_mcp_name(policy(), "mcp__github__evil__run").rule == "policy.mcp_unlisted"
    assert met_mcp_name(policy(), "mcp__github__create_issue") is None
    one = parse('{"v": 1, "mcp": {"rules": [{"server": "a__b", "level": "deny"}]}}')
    assert level(met_mcp_name(one, "mcp__a__b__c")) == "deny"
    assert met_mcp_name(one, "Bash") is None and met_mcp_name(one, None) is None


@pytest.mark.parametrize("name", ["mcp__other", "mcp__other__", "mcp__", "mcp____x", "mcp__s__" + "_" * 5000, "mcp__" + "a__" * 200 + "t",
                                  "mcp__" + "_" * 290, "mcp__" + "a__" * 9 + "t", "mcp__s__" + "_" * 20000])
def test_a_servers_tool_whose_server_cannot_be_told_meets_the_strongest_thing_the_file_says(name):
    import time
    start = time.perf_counter()
    met = met_mcp_name(policy(), name)
    assert (met.level, met.rule) == ("deny", "policy.mcp_unreadable")
    assert level(met_mcp_name(parse('{"v": 1, "mcp": {"unlisted": "ask"}}'), name)) == "ask"
    assert met_mcp_name(parse('{"v": 1}'), name) is None
    assert time.perf_counter() - start < 0.5


def test_a_server_in_a_rule_is_its_own_name():
    for text in ('{"v": 1, "mcp": {"rules": [{"server": "mcp__prod-db", "level": "deny"}]}}',
                 '{"v": 1, "mcp": {"known": ["mcp__github"]}}'):
        with pytest.raises(PolicyError):
            parse(text)


def test_with_the_servers_own_name_from_the_agent_the_name_is_cut_there():
    assert met_mcp_name(policy(), "mcp__github__evil__run", server="github") is None
    assert met_mcp_name(policy(), "mcp__github__evil__run", server="github__evil").rule == "policy.mcp_unlisted"
    # A server name that is not the start of the tool's name is not believed.
    assert met_mcp_name(policy(), "mcp__notion__search", server="github").rule == "policy.mcp_unlisted"


def test_no_pattern_makes_matching_slow():
    import time
    slow = parse(json.dumps({"v": 1, "web": {"rules": [{"host": "*a" * 60 + "*b", "level": "ask"}]},
                             "mcp": {"rules": [{"server": "*a" * 60 + "*b", "tool": "*a" * 60 + "*b", "level": "ask"}]}}))
    start = time.perf_counter()
    assert met_web(slow, "https://" + "a" * 240 + ".test/") is None
    assert met_mcp(slow, "a" * 5000, "a" * 5000) is None
    assert time.perf_counter() - start < 0.5


@pytest.mark.parametrize("pattern, name, want", [
    ("*", "", True), ("*", "x", True), ("a*", "a", True), ("*a", "ba", True), ("a*a", "a", False), ("a*a", "aa", True),
    ("a*b*c", "abc", True), ("a*b*c", "axxbxxc", True), ("a*b*c", "acb", False), ("*ab*ab*", "abab", True),
    ("*ab*ab*", "aba", False), ("a**b", "ab", True), ("x", "x", True), ("x", "X", False), ("a*b", "a\nb", True),
])
def test_the_star(pattern, name, want):
    assert tool_policy._fits(pattern, name) is want


def test_a_host_named_in_a_rule_is_also_every_host_under_it():
    one = parse('{"v": 1, "web": {"known": ["good.example"], "unlisted": "ask", "rules": [{"host": "evil.example", "level": "deny"}]}}')
    assert level(met_web(one, "https://www.evil.example/")) == "deny"
    assert level(met_web(one, "https://a.b.evil.example/")) == "deny"
    assert level(met_web(one, "https://notevil.example/")) == "ask"
    assert met_web(one, "https://docs.good.example/") is None
    assert level(met_web(one, "https://good.example.evil.org/")) == "ask"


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
    # Characters a fetcher folds into ASCII ones: it goes to pastebin.com.
    "https://pastebin\u3002com/x", "https://pastebin\uff0ecom/x", "https://\uff50astebin.com/x",
    "https://paste\u00adbin.com/x", "https://paste\u200bbin.com/x", "https://b\u00fccher.de/",
    "https://" + "a" * 254 + "/",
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
    '{"v": 1, "mcp": {"known": [" a"]}}', '{"v": 1, "mcp": {"known": ["a "]}}', '{"v": 1, "mcp": {"known": ["a\\tb"]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "a", "tool": "b c", "level": "deny"}]}}',
    '{"v": 1, "web": {"known": ["a b"]}}',
    '{"v": 1, "mcp": {"rules": {}}}', '{"v": 1, "mcp": {"rules": [[]]}}',
    '{"v": 1, "mcp": {"rules": [{"level": "deny"}]}}',                     # no server
    '{"v": 1, "mcp": {"rules": [{"server": "x"}]}}',                       # no level
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "tool": ""}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "host": "y"}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "note": 1}]}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "note": "two\\nlines"}]}}',
    '{"v": 1, "web": {"rules": [{"host": "x.com", "level": "deny", "tool": "*"}]}}',
    '{"v": 1, "web": {"rules": [{"server": "x.com", "level": "deny"}]}}',
    # A host that would be read and never met.
    '{"v": 1, "web": {"rules": [{"host": "https://x.com", "level": "deny"}]}}',
    '{"v": 1, "web": {"rules": [{"host": "x.com:443", "level": "deny"}]}}',
    '{"v": 1, "web": {"rules": [{"host": "x.com/", "level": "deny"}]}}',
    '{"v": 1, "web": {"rules": [{"host": "b\\u00fccher.de", "level": "deny"}]}}',
    '{"v": 1, "web": {"known": ["x.com/path"]}}', '{"v": 1, "web": {"known": ["[::1]"]}}',
    # A key written twice.
    '{"v": 1, "v": 1}', '{"v": 1, "web": {}, "web": {}}',
    '{"v": 1, "mcp": {"rules": [{"server": "x", "level": "deny", "level": "ask"}]}}',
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
    seen.add(met_mcp_name(policy(), "mcp__other").rule)
    assert seen == tool_policy.RULE_IDS


def test_reading_the_rules_does_not_load_the_command_judge():
    import subprocess
    import sys
    code = "import sys; import boxdawn_guard.tool_policy; print('boxdawn_guard.command_guard' in sys.modules, 'tree_sitter' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    assert out == ["False", "False"]


# An agent writes a server's name into its tools' names with every character but letters, digits, `_` and
# `-` as `_`; beside the tool's name it may give the server's own name.
NAMES = [("bad.server", "mcp__bad_server__run"), ("bad server", "mcp__bad_server__run"),
         ("claude.ai Gmail", "mcp__claude_ai_Gmail__send_message"), ("plugin:x:docs", "mcp__plugin_x_docs__get"),
         ("bad", "mcp__bad__run")]


@pytest.mark.parametrize("own,tool_name", NAMES)
def test_a_rule_naming_a_server_by_its_own_name_or_as_its_tools_are_named_is_met(own, tool_name):
    as_in_tools = tool_name[len("mcp__"):tool_name.rindex("__")]
    for written in (own, as_in_tools):
        rules = parse(json.dumps({"v": 1, "mcp": {"rules": [{"server": written, "tool": "*", "level": "deny"}]}}))
        for given in (own, as_in_tools, None):
            met = met_mcp_name(rules, tool_name, server=given)
            assert met is not None and (met.level, met.rule) == ("deny", "policy.mcp"), (written, given)
        known = parse(json.dumps({"v": 1, "mcp": {"known": [written], "unlisted": "deny"}}))
        for given in (own, as_in_tools, None):
            assert met_mcp_name(known, tool_name, server=given) is None, (written, given)


@pytest.mark.parametrize("known, name, tool_name, is_known", [
    ("결제서버", "결제서버", "mcp________run", True),
    ("결제서버", "메일서버", "mcp________run", False),
    ("결제서버", None, "mcp________run", False),
    ("____", "결제서버", "mcp________run", False),
    ("a가b", "a_b", "mcp__a_b__run", False), ("a_b", "a가b", "mcp__a_b__run", False),
    ("사내 문서", "사내_문서", "mcp_________run", True),
    ("결제*", "결제서버", "mcp________run", True), ("결제*", "메일서버", "mcp________run", False),
    ("claude_ai_Gmail", "claude.ai Gmail", "mcp__claude_ai_Gmail__run", True)])
def test_a_known_server_named_in_letters_outside_ascii(known, name, tool_name, is_known):
    policy = parse(json.dumps({"v": 1, "mcp": {"known": [known], "unlisted": "deny"}}))
    assert (met_mcp_name(policy, tool_name, server=name) is None) is is_known


def test_a_rule_for_a_server_in_such_letters_is_met():
    policy = parse(json.dumps({"v": 1, "mcp": {"rules": [{"server": "결제서버", "level": "deny"}]}}))
    for name in ("결제서버", None):
        assert met_mcp_name(policy, "mcp________run", server=name).level == "deny"


def test_another_server_is_still_another():
    rules = parse('{"v": 1, "mcp": {"known": ["bad.server"], "unlisted": "deny", '
                  '"rules": [{"server": "good.one", "level": "deny"}, {"server": "a*.b", "level": "ask"}]}}')
    assert met_mcp_name(rules, "mcp__bad_server__run", server="bad.server") is None
    assert met_mcp_name(rules, "mcp__badXserver__run").rule == "policy.mcp_unlisted"
    assert met_mcp_name(rules, "mcp__good_one__run", server="good.one").rule == "policy.mcp"
    assert met_mcp_name(rules, "mcp__goodone__run").rule == "policy.mcp_unlisted"
    assert met_mcp_name(rules, "mcp__axx_b__run").level == "deny"  # the pattern's `*` stays a `*`: asked, and unlisted
    assert met_mcp(parse('{"v": 1, "mcp": {"rules": [{"server": "a*.b", "level": "ask"}]}}'), "axx_b", "run").level == "ask"
    assert met_mcp(parse('{"v": 1, "mcp": {"rules": [{"server": "a*.b", "level": "ask"}]}}'), "a_b_c", "run") is None
