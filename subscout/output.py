"""Live terminal dashboard for concurrent host discovery.

Design goals (all driven by real use):

* Every host keeps ONE stable block, in discovery order -- rows never reorder
  or jump around.
* Nothing is ever hidden: when the live area fills the screen, the oldest
  *settled* blocks are printed into the normal terminal scrollback (scroll up
  to read them) and the live area keeps going below.
* A host with many open ports wraps onto extra lines instead of being cut off.
* The bottom of the screen always shows the current pipeline stage with a
  progress bar, so the tool never looks hung.
* Piped / non-interactive output falls back to plain, greppable text cards.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import time

from rich.console import Console, Group
from rich.live import Live
from rich.text import Text

from subscout.core.models import Host
from subscout.core.progress import ProgressReporter

_INDENT = 11          # width of the "    ports  " style prefix on detail lines
_MAX_DETAIL_LINES = 8  # per field; a host with 100+ ports still stays bounded
_BAR_WIDTH = 24


class _LiveLogHandler(logging.Handler):
    """Print log lines *above* the live area instead of through it.

    logging.basicConfig() binds its handler to the real stderr, which Rich
    cannot intercept, so -v/--debug lines would otherwise tear the display.
    """

    def __init__(self, console: Console) -> None:
        super().__init__()
        self._console = console

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._console.print(Text(self.format(record)), soft_wrap=True)
        except Exception:  # noqa: BLE001 - logging must never break a scan
            self.handleError(record)


class _Dashboard:
    def __init__(self, renderer: "TerminalRenderer") -> None:
        self.renderer = renderer

    def __rich__(self) -> Group:
        return self.renderer._render()


class TerminalRenderer:
    def __init__(self) -> None:
        self.color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.dashboard_active = sys.stdout.isatty()
        self._console = Console()
        self._live: Live | None = None
        self._ticker: asyncio.Task | None = None
        self._depth = 0  # start()/stop() nesting (sibling sub-scans share us)
        self._hosts: dict[str, Host] = {}
        self._order: list[str] = []          # blocks currently in the live area
        self._flushed: set[str] = set()      # already printed to scrollback
        self._activities: dict[str, dict[str, str]] = {}
        self._finalized: set[str] = set()
        self._progress: tuple[str, int, int, float] | None = None
        self._final = False
        self._saved_handlers: list[logging.Handler] = []

    # ------------------------------------------------------------------ life
    def start(self) -> None:
        self._depth += 1
        if not self.dashboard_active or self._live is not None:
            return
        self._final = False
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        # Refresh from the event-loop thread itself (no background thread)
        # so rendering never races with the scan mutating host state.
        self._live = Live(
            _Dashboard(self), console=self._console, auto_refresh=loop is None,
            refresh_per_second=8, transient=False, vertical_overflow="crop",
        )
        self._live.start(refresh=True)
        if loop is not None:
            self._ticker = loop.create_task(self._tick())
        ProgressReporter.sink = self._on_progress
        root = logging.getLogger()
        self._saved_handlers = [
            h for h in root.handlers
            if isinstance(h, logging.StreamHandler)
            and not isinstance(h, logging.FileHandler)
            and getattr(h, "stream", None) in (sys.stderr, sys.__stderr__)
        ]
        for h in self._saved_handlers:
            root.removeHandler(h)
            lh = _LiveLogHandler(self._console)
            lh.setFormatter(h.formatter)
            lh.setLevel(h.level)
            root.addHandler(lh)

    async def _tick(self) -> None:
        while True:
            await asyncio.sleep(0.125)
            if self._live is not None:
                self._live.refresh()

    def stop(self) -> None:
        self._depth = max(self._depth - 1, 0)
        if self._depth > 0 or self._live is None:
            return
        if self._ticker is not None:
            self._ticker.cancel()
            self._ticker = None
        ProgressReporter.sink = None
        self._final = True  # final frame: every remaining block, no bar/dots
        self._live.stop()   # Live prints its last frame uncropped
        self._live = None
        root = logging.getLogger()
        for h in list(root.handlers):
            if isinstance(h, _LiveLogHandler):
                root.removeHandler(h)
        for h in self._saved_handlers:
            root.addHandler(h)
        self._saved_handlers = []

    def _on_progress(self, label: str, done: int, total: int, started: float) -> None:
        self._progress = (label, done, total, started)

    # ------------------------------------------------------------- events
    def discovered(self, host: Host, *, debug: bool = False) -> None:
        self._track(host)
        if not self.dashboard_active:
            ips = ", ".join(sorted(host.ips)) or "DNS record found"
            suffix = f" via {', '.join(sorted(host.sources()))}" if debug else ""
            print(f"  FOUND  {host.name}  {ips}{suffix}", flush=True)
        else:
            self._flush_overflow()

    def activity(self, host: Host, key: str, label: str, active: bool) -> None:
        self._track(host)
        if host.name in self._flushed:
            return
        activities = self._activities.setdefault(host.name, {})
        if active:
            activities[key] = label
        else:
            activities.pop(key, None)
            self._flush_overflow()

    def finalized(self, host: Host) -> None:
        self._track(host)
        self._finalized.add(host.name)
        if not self.dashboard_active:
            self._print_card(host)
        else:
            self._flush_overflow()

    def no_ip(self, host: Host) -> None:
        self.finalized(host)

    def _track(self, host: Host) -> None:
        if host.name not in self._hosts:
            self._order.append(host.name)
        self._hosts[host.name] = host

    # --------------------------------------------------------------- state
    def _settled(self, name: str) -> bool:
        return name in self._finalized and not self._activities.get(name)

    def _state(self, host: Host) -> tuple[str, str]:
        """(label, rich style) for the host's current state."""
        activities = self._activities.get(host.name, {})
        if activities and not self._final:
            n = int(time.monotonic() * 2) % 3 + 1  # . .. ... then back to .
            return " + ".join(activities.values()) + "." * n + " " * (3 - n), "yellow"
        if host.name in self._finalized:
            if host.live:
                statuses = list(host.http_ports.values())
                if statuses and all(status >= 400 for status in statuses):
                    return "HTTP ERROR", "bold yellow"
                return "WEB READY", "bold green"
            if host.open_ports:
                return "SERVICE READY", "bold yellow"
            if host.ips:
                return "NO OPEN PORTS", "bold red"
            return "NO IP ADDRESS", "bold red"
        return "DNS RESOLVED", "cyan"

    # ------------------------------------------------------------- layout
    def _width(self) -> int:
        return max(self._console.width, 60)

    @staticmethod
    def _status_style(status: int) -> str:
        if status < 300:
            return "green"
        if status < 400:
            return "cyan"
        if status < 500:
            return "yellow"
        return "red"

    def _wrap(self, label: str, items: list[tuple[str, str]], width: int) -> list[Text]:
        """Lay `items` out in lines of at most `width` columns, never splitting one."""
        avail = max(width - _INDENT, 20)
        lines: list[list[tuple[str, str]]] = [[]]
        used = 0
        for text, style in items:
            if len(text) > avail:
                text = text[: avail - 1] + "…"
            need = len(text) + (2 if lines[-1] else 0)
            if lines[-1] and used + need > avail:
                lines.append([])
                used, need = 0, len(text)
            lines[-1].append((text, style))
            used += need
        hidden = 0
        if len(lines) > _MAX_DETAIL_LINES:
            hidden = sum(len(line) for line in lines[_MAX_DETAIL_LINES:])
            lines = lines[:_MAX_DETAIL_LINES]
        out: list[Text] = []
        for i, line in enumerate(lines):
            t = Text(no_wrap=True, overflow="ellipsis")
            t.append("   │ ", style="bright_black")
            t.append(f"{label:<5} " if i == 0 else " " * 6, style="dim")
            for j, (text, style) in enumerate(line):
                if j:
                    t.append("  ")
                t.append(text, style=style)
            if hidden and i == len(lines) - 1:
                t.append(f"  (+{hidden} more)", style="dim")
            out.append(t)
        return out

    def _block(self, host: Host, name_w: int) -> list[Text]:
        label, style = self._state(host)
        dot_style = style.replace("bold ", "")
        ips = sorted(host.ips)
        ip_text = ", ".join(ips[:2]) + (f" +{len(ips) - 2}" if len(ips) > 2 else "")
        head = Text(no_wrap=True, overflow="ellipsis")
        head.append(" ● ", style=dot_style)
        head.append(host.name.ljust(name_w), style="bold bright_cyan")
        head.append("  ")
        head.append((ip_text or "DNS record only").ljust(18), style="" if ips else "dim")
        head.append("  ")
        head.append(label, style=style)
        lines = [head]
        width = self._width()
        if host.open_ports:
            lines += self._wrap(
                "ports",
                [(f"{p}/{lbl}", "yellow") for p, lbl in sorted(host.open_ports.items())],
                width,
            )
        if host.http_ports:
            lines += self._wrap(
                "web",
                [
                    (f"{p}/{'https' if p in (443, 8443) else 'http'}→{st}", self._status_style(st))
                    for p, st in sorted(host.http_ports.items())
                ],
                width,
            )
        if host.tech_stack:
            lines += self._wrap("tech", [(t, "magenta") for t in sorted(host.tech_stack)], width)
        if host.infra_label:
            lines += self._wrap("infra", [(host.infra_label, "blue")], width)
        return lines

    def _safe_block(self, name: str, name_w: int) -> list[Text]:
        try:
            return self._block(self._hosts[name], name_w)
        except RuntimeError:  # a set/dict mutated mid-render; next tick is fine
            return [Text(f" ● {name}", no_wrap=True)]

    def _name_width(self, names: list[str]) -> int:
        longest = max((len(n) for n in names), default=10)
        return min(max(longest, 12), max(self._width() - 45, 24))

    def _budget(self) -> int:
        # rule + progress + counters + "more below" note + cursor line
        return max(self._console.height - 5, 6)

    def _flush_overflow(self) -> None:
        """Move the oldest *settled* blocks into the normal scrollback."""
        if self._live is None or self._final:
            return
        names = list(self._order)
        name_w = self._name_width(names)
        blocks = {n: self._safe_block(n, name_w) for n in names}
        total = sum(len(b) for b in blocks.values())
        budget = self._budget()
        while total > budget:
            victim = next((n for n in self._order if self._settled(n)), None)
            if victim is None:
                break  # everything left is still being worked on
            self._console.print(Group(*blocks[victim]))
            self._order.remove(victim)
            self._flushed.add(victim)
            total -= len(blocks.pop(victim))

    # ------------------------------------------------------------- render
    def _counters(self) -> Text:
        hosts = list(self._hosts.values())
        web = sum(1 for h in hosts if h.live)
        svc = sum(1 for h in hosts if not h.live and h.open_ports)
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append(f" {len(hosts)} found", style="bold cyan")
        t.append(f"  ·  {web} web", style="green")
        t.append(f"  ·  {svc} service-only", style="yellow")
        t.append("  ·  Enter = skip stage", style="dim")
        return t

    def _bar(self) -> Text:
        t = Text(no_wrap=True, overflow="ellipsis")
        if self._progress is None:
            t.append(" ▸ starting…", style="bold yellow")
            return t
        label, done, total, started = self._progress
        total = max(total, 1)
        filled = min(_BAR_WIDTH, int(_BAR_WIDTH * done / total))
        pct = min(100, int(done * 100 / total))
        t.append(" ▸ ", style="bold yellow")
        t.append(f"{label:<32} ", style="bold")
        t.append("█" * filled, style="green")
        t.append("░" * (_BAR_WIDTH - filled), style="bright_black")
        t.append(f"  {done}/{total}  {pct:3d}%  {time.monotonic() - started:5.1f}s")
        return t

    def _render(self) -> Group:
        names = list(self._order)
        name_w = self._name_width(names)
        parts: list[Text] = []
        if self._final:
            for n in names:
                parts.extend(self._safe_block(n, name_w))
            return Group(*parts)
        used = 0
        shown = 0
        budget = self._budget()
        for n in names:
            block = self._safe_block(n, name_w)
            if used + len(block) > budget:
                break
            parts.extend(block)
            used += len(block)
            shown += 1
        if shown < len(names):
            parts.append(Text(f"   … {len(names) - shown} more host(s) queued below", style="dim"))
        parts.append(Text("─" * self._width(), style="bright_black", no_wrap=True))
        parts.append(self._bar())
        parts.append(self._counters())
        return Group(*parts)

    # -------------------------------------------------------- plain output
    @staticmethod
    def _ports(host: Host) -> str:
        return "  ".join(f"{p}/{lbl}" for p, lbl in sorted(host.open_ports.items())) or "-"

    @staticmethod
    def _web(host: Host) -> str:
        return "  ".join(
            f"{p}/{('https' if p in (443, 8443) else 'http')}→{st}"
            for p, st in sorted(host.http_ports.items())
        ) or "-"

    def _print_card(self, host: Host) -> None:
        if host.live:
            state = "LIVE WEB"
        elif host.open_ports:
            state = "LIVE SERVICE"
        elif host.ips:
            state = "NO OPEN PORTS"
        else:
            state = "NO IP ADDRESS"
        print(f"\n[{state}] {host.name}")
        print(f"  IP:    {', '.join(sorted(host.ips)) or '-'}")
        print(f"  PORTS: {self._ports(host)}")
        print(f"  WEB:   {self._web(host)}")
        print(f"  TECH:  {', '.join(sorted(host.tech_stack)) or '-'}", flush=True)


def heading(text: str) -> str:
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        return f"\033[1;96m{text}\033[0m"
    return text
