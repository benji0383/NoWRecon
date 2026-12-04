"""Lightweight progress reporting for long-running async stages.

No tqdm/rich dependency -- just a single carriage-return-updated line on
stderr, since stdout is reserved for the CLI's final JSON/summary output and
scripts piping that output shouldn't see progress noise. Falls back to a
no-op when stderr isn't a terminal (redirected to a file, CI, etc.).

This exists specifically because deep-mode stages (DNS resolution across
hundreds of candidates, TLS/HTTP/PTR correlation, vhost probing) can run for
minutes with no output at all, which reads as a hang even when everything
is working -- see the pipeline's `gather_with_progress` call sites.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from collections.abc import Awaitable, Callable, Sequence

_BAR_WIDTH = 24
_MIN_RENDER_INTERVAL = 0.1  # seconds; throttles redraws on fast stages


class ProgressReporter:
    """A single bar that can be handed to many stages in a row: `reset()`
    re-labels it and restarts its count without ending the terminal line,
    so an operator sees one continuous bar that relabels itself as the
    scan moves through stages, instead of a fresh bar appearing below the
    last one every time. `finish()` is the only thing that actually ends
    the line (a trailing newline) -- call it once, at the very end of the
    whole run, not after each stage. A reporter never explicitly closed
    (standalone use, or an exception path) just leaves its last render on
    screen, which is harmless.
    """

    # When set (by the live terminal dashboard), every reporter reports its
    # state here instead of writing a carriage-return line to stderr, which
    # would tear the dashboard. Signature: sink(label, done, total, started_at).
    sink: Callable[[str, int, int, float], None] | None = None

    def __init__(self, label: str, total: int, enabled: bool | None = None):
        self.enabled = sys.stderr.isatty() if enabled is None else enabled
        self.label = label
        self.total = max(total, 1)
        self.done = 0
        self.start = time.monotonic()
        self._last_render = 0.0

    def reset(self, label: str, total: int) -> None:
        self.label = label
        self.total = max(total, 1)
        self.done = 0
        self.start = time.monotonic()
        self._last_render = 0.0
        self._notify()

    def _notify(self) -> None:
        if ProgressReporter.sink is not None:
            ProgressReporter.sink(self.label, self.done, self.total, self.start)

    def advance(self, n: int = 1) -> None:
        self.done += n
        if ProgressReporter.sink is not None:
            self._notify()
            return
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self._last_render >= _MIN_RENDER_INTERVAL or self.done >= self.total:
            self._render(now)
            self._last_render = now

    def _render(self, now: float) -> None:
        pct = min(100, int(self.done * 100 / self.total))
        filled = int(_BAR_WIDTH * self.done / self.total)
        bar = "#" * filled + "-" * (_BAR_WIDTH - filled)
        elapsed = now - self.start
        sys.stderr.write(
            f"\r  {self.label:<28} [{bar}] {self.done}/{self.total} ({pct:3d}%) {elapsed:5.1f}s"
        )
        sys.stderr.flush()

    def finish(self) -> None:
        if ProgressReporter.sink is None and self.enabled:
            sys.stderr.write("\n")
            sys.stderr.flush()


async def gather_with_progress(
    label: str,
    coros: Sequence[Awaitable],
    logger: logging.Logger | None = None,
    skip_event: asyncio.Event | None = None,
    reporter: ProgressReporter | None = None,
) -> list:
    """Run `coros` concurrently (however they were already constrained --
    e.g. by a semaphore inside each one), showing a progress bar and logging
    a start/finish summary. Exceptions from individual items are swallowed
    and logged at debug level so one bad item can't abort the whole stage
    (mirrors the per-source error isolation used elsewhere in the pipeline).

    `skip_event`, when given, lets an operator bail out of just THIS stage
    (not the whole scan): the moment it's set, whatever's still in flight
    here is cancelled and already-collected results are returned, same as
    a stage that ran to completion -- the rest of the pipeline picks up
    normally from there. See Pipeline._start_skip_listener for what sets it
    (Enter on stdin) and consumes/clears it after each stage.

    `reporter`, when given, is an existing ProgressReporter this call
    reuses (via `reset()`) instead of creating and closing its own -- this
    is how a whole scan shows ONE continuous bar across every stage
    instead of a fresh one appearing after each. The caller owns that
    reporter's lifetime and calls `finish()` on it once, at the very end.
    """
    total = len(coros)
    if total == 0:
        return []

    if logger:
        logger.info("%s: %d item(s)", label, total)

    owns_reporter = reporter is None
    if reporter is None:
        reporter = ProgressReporter(label, total)
    else:
        reporter.reset(label, total)
    tasks: set[asyncio.Task] = {asyncio.ensure_future(c) for c in coros}
    skip_waiter = asyncio.ensure_future(skip_event.wait()) if skip_event is not None else None
    results = []

    try:
        while tasks:
            waitables = tasks | ({skip_waiter} if skip_waiter is not None else set())
            done, _pending = await asyncio.wait(waitables, return_when=asyncio.FIRST_COMPLETED)

            if skip_waiter is not None and skip_waiter in done:
                still_running = [t for t in tasks if not t.done()]
                for t in still_running:
                    t.cancel()
                if still_running:
                    await asyncio.gather(*still_running, return_exceptions=True)
                skipped = total - reporter.done
                msg = f"{label}: skipped ({reporter.done}/{total} done, {skipped} abandoned) -- moving on"
                if logger:
                    logger.info(msg)
                else:
                    print(f"  {msg}", flush=True)
                break

            for t in done:
                tasks.discard(t)
                try:
                    results.append(t.result())
                except Exception as exc:  # noqa: BLE001 -- isolate, never abort the stage
                    if logger:
                        logger.debug("%s: item failed: %s", label, exc)
                    results.append(None)
                reporter.advance()
    finally:
        if owns_reporter:
            reporter.finish()
        if skip_waiter is not None:
            if not skip_waiter.done():
                skip_waiter.cancel()
            if skip_event is not None:
                skip_event.clear()  # consumed -- the next stage starts unskipped

    if logger:
        logger.info("%s: done in %.1fs", label, time.monotonic() - reporter.start)
    return results
