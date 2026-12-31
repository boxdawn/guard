from boxdawn_guard import hook_time

hook_time.start()  # first: a line is decided within its time from here (`hook_time.LINE_SECONDS`)

import os  # noqa: E402
import sys  # noqa: E402

if sys.argv[1:2] == ["fetch-rules"]:
    # Session start. stderr only: a SessionStart hook's stdout goes into
    # Claude's context.
    from boxdawn_guard.rules_bundle import fetch, project_turns_requests
    held = project_turns_requests(os.environ.get("CLAUDE_PROJECT_DIR"))
    if held:
        print(f"boxdawn guard rules: not asked for; {held}", file=sys.stderr)
        sys.exit(0)
    result = fetch(os.environ.get("CLAUDE_PLUGIN_OPTION_API_KEY"), os.environ.get("CLAUDE_PLUGIN_DATA"))
    print(f"boxdawn guard rules: {result}", file=sys.stderr)
    # The block record goes only on the key the server just accepted, and
    # not at all when the customer keeps it local (plugin setting).
    keep_local = (os.environ.get("CLAUDE_PLUGIN_OPTION_KEEP_BLOCKS_LOCAL") or "").lower() in ("true", "1", "yes")
    if result == "stored" and not keep_local:
        from boxdawn_guard.block_send import send
        sent = send(os.environ.get("CLAUDE_PLUGIN_OPTION_API_KEY"), os.environ.get("CLAUDE_PLUGIN_DATA"))
        print(f"boxdawn guard block record: {sent}", file=sys.stderr)
    sys.exit(0)

if sys.argv[1:2] in (["undo"], ["undo-start"], ["undo-clean"]):
    from boxdawn_guard.undo import _cli
    sys.exit(_cli(sys.argv[1:]))

if sys.argv[1:2] in (["record"], ["codex-record"], ["calls"]):
    # `record`: PostToolUse and PostToolUseFailure, in the background (async). No decision, no output.
    # `codex-record`: the same from Codex's `PostToolUse`.
    from boxdawn_guard.call_log import _cli
    sys.exit(_cli(sys.argv[1:]))

if sys.argv[1:2] == ["definitions"]:
    # SessionStart and ConfigChange: one line when the MCP servers or hooks defined here changed. No decision.
    from boxdawn_guard.definitions_seen import main
    sys.exit(main())

if sys.argv[1:2] == ["policy-hook"]:
    # PreToolUse for `mcp__.*|WebFetch`, from managed settings or a person's own (`policy on`): the rule files.
    from boxdawn_guard.policy_hook import main
    sys.exit(main())

if sys.argv[1:2] == ["mcp-hook"]:
    # PreToolUse for a connected server's tool whose name says it deletes or runs a statement (`mcp_deletes`).
    from boxdawn_guard.mcp_deletes import main
    sys.exit(main())

if sys.argv[1:2] == ["policy"]:
    from boxdawn_guard.policy_hook import cli
    sys.exit(cli(sys.argv[1:]))

if sys.argv[1:2] == ["log"]:
    from boxdawn_guard.judgment_log import _cli
    sys.exit(_cli(sys.argv[1:]))

if sys.argv[1:2] == ["status"]:
    from boxdawn_guard.guard_status import cli
    sys.exit(cli(sys.argv[1:]))

if sys.argv[1:2] == ["ci-notice"]:
    # PostToolUse, in the background (asyncRewake): exit 2 wakes the agent with stderr.
    from boxdawn_guard.ci_notice import main
    sys.exit(main())

if sys.argv[1:2] == ["copilot-hook"]:
    from boxdawn_guard.copilot_hook import main
elif sys.argv[1:2] == ["copilot-prompt"]:
    from boxdawn_guard.copilot_hook import prompt_main as main
elif sys.argv[1:2] == ["droid-prompt"]:
    from boxdawn_guard.copilot_hook import droid_prompt_main as main
elif sys.argv[1:2] == ["cursor-hook"]:
    from boxdawn_guard.cursor_hook import main
elif sys.argv[1:2] == ["cursor-undo"]:
    from boxdawn_guard.cursor_hook import undo_main
    sys.exit(undo_main(sys.argv[2:]))
elif sys.argv[1:2] == ["codex-hook"]:
    from boxdawn_guard.codex_hook import main
elif sys.argv[1:2] == ["codex-prompt"]:
    from boxdawn_guard.codex_hook import prompt_main as main
elif sys.argv[1:2] == ["codex-start"]:
    from boxdawn_guard.codex_hook import start_main as main
elif sys.argv[1:2] == ["agy-hook"]:
    from boxdawn_guard.agy_hook import main
elif sys.argv[1:2] == ["agy-start"]:
    from boxdawn_guard.agy_hook import start_main as main
elif sys.argv[1:2] == ["agy-prompt"]:
    from boxdawn_guard.agy_hook import prompt_main as main
elif sys.argv[1:2] == ["opencode-hook"]:
    from boxdawn_guard.opencode_hook import main
elif sys.argv[1:2] == ["opencode-start"]:
    from boxdawn_guard.opencode_hook import start_main as main
elif sys.argv[1:2] == ["opencode-undo"]:
    from boxdawn_guard.opencode_hook import undo_main
    sys.exit(undo_main(sys.argv[2:]))
elif sys.argv[1:2] == ["gemini-hook"]:
    from boxdawn_guard.gemini_hook import main
elif sys.argv[1:2] == ["gemini-start"]:
    from boxdawn_guard.gemini_hook import start_main as main
elif sys.argv[1:2] == ["gemini-undo"]:
    from boxdawn_guard.gemini_hook import undo_main
    sys.exit(undo_main(sys.argv[2:]))
else:
    # An ordinary Write or Edit ends here, with the same no decision `command_hook` gives it,
    # before the judging code loads (most of the hook's time). Anything else reads on as before.
    import io
    try:
        raw = sys.stdin.buffer.read()
    except Exception:  # noqa: BLE001 - no stdin to read: `command_hook` says what to do
        raw = None
    if raw is not None and sys.argv[1:]:
        # A word this build does not know: a newer hooks.json's line, run by this program until the next
        # session's start puts the newer one in place (a session kept open through an update, after
        # /reload-plugins). A line for a call that already ran, or one that only tells, is not this hook's to
        # judge again: no output. Those events are named here; any other name (another agent's event before
        # a call has its own: `BeforeTool`, `beforeShellExecution`, `preToolUse`), none, or an input this
        # cannot read is judged as ever, so that a newer line before a call is never passed unjudged.
        import json
        try:
            event = json.loads(raw.decode("utf-8-sig")).get("hook_event_name")
        except Exception:  # noqa: BLE001 - not an object this can read: judged as ever
            event = None
        if isinstance(event, str) and event in (
                "PostToolUse", "PostToolUseFailure", "SessionStart", "ConfigChange", "UserPromptSubmit", "Stop",
                "SubagentStop", "SessionEnd", "Notification", "PreCompact"):
            sys.exit(0)
    if raw is not None:
        from boxdawn_guard.settings_paths import not_judged, ordinary_change
        try:
            fast = ordinary_change(raw) or not_judged(raw)  # a tool that is not judged: no decision either
        except Exception:  # noqa: BLE001 - unsure: the judging code decides
            fast = False
        if fast:
            sys.exit(0)
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    from boxdawn_guard.command_hook import main

sys.exit(main())
