"""A hook's time. A host stops a hook that takes too long (Codex and Grok Build after 15 s), and
some hosts then let the call through. So a line's judging stops `LINE_SECONDS` after the hook
started and asks about the line (`command_guard`). Should something the judging cannot stop in
between hold the hook longer (one long look at the disk), a timer answers in its place
`MARGIN_SECONDS` later (`Answer`).

Light: `packaging/guard_entry.py` loads it first, before the judging code."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from typing import Callable, Optional

LINE_SECONDS = 8.0    # from the hook's start, the program's own start in it; then the line is asked about
MARGIN_SECONDS = 2.0  # this much later, the timer answers
_ENDING_SECONDS = 5.0  # how long the hook waits for the timer that is answering to end the program

_started: Optional[float] = None
# How many times a line's time, or its functions' share of it, ran out in this program (`command_guard`).
cuts = 0
# Not a rule: `command_hook.last_rules` gives it beside the rules when the last line was cut short.
CUT_SHORT = "cut_short"


def start() -> None:
    """The hook starts: `packaging/guard_entry.py` calls this first."""
    global _started
    _started = time.monotonic()


def started() -> Optional[float]:
    """When the hook started (`start`); None in a program that did not say (a test, a call from Python)."""
    return _started


class Answer:
    """What a hook prints, once: by the hook (`say`), or by the timer `LINE_SECONDS +
    MARGIN_SECONDS` after the hook started, whichever comes first. The timer gives the
    decision it was told of (`decided`), or else `late()`, and ends the program: judging that
    holds the hook past its time must not hold the answer too. `late` must not wait on anything.
    The timer is a thread: it cannot stop a step that holds the interpreter."""

    def __init__(self, late: Callable[[], Optional[dict]], seconds: Optional[float] = None) -> None:
        self._said = threading.Lock()  # never released: the first answer is the only one
        self._decided: list = []
        self._late = late
        seconds = LINE_SECONDS + MARGIN_SECONDS if seconds is None else seconds
        self._at = (time.monotonic() if _started is None else _started) + seconds
        self._timer = threading.Timer(self.left(), self._too_late)
        self._timer.daemon = True
        self._timer.start()

    def left(self) -> float:
        """The seconds before the timer answers."""
        return max(0.0, self._at - time.monotonic())

    def decided(self, out: Optional[dict]) -> None:
        """The decision is made: from now on the timer gives it."""
        self._decided.append(out)

    def stop(self) -> None:
        """No timer from here on: what is left takes no more than the host gives it."""
        self._timer.cancel()

    def say(self, out: Optional[dict]) -> bool:
        """Print `out` (nothing for None), unless an answer went out already. While the timer
        answers, the hook waits for it to end the program: a program that ends with the timer
        still writing stops with a fatal error, not exit 0."""
        if not self._said.acquire(blocking=False):
            if threading.current_thread() is not self._timer:
                self._timer.join(_ENDING_SECONDS)
            return False
        self._timer.cancel()
        if out is not None:
            sys.stdout.write(json.dumps(out))
            sys.stdout.flush()
        return True

    def _too_late(self) -> None:
        try:
            out = self._decided[0] if self._decided else self._late()
        except Exception:  # noqa: BLE001 - no answer of its own: the hook goes on as it would have
            return
        if self.say(out):
            os._exit(0)
