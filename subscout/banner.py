"""NoWRecon's startup banner.

A hand-built block-letter font (just the handful of letters NoWRecon
actually needs: N O W R E C), not a pyfiglet dependency -- this project's
own stance throughout has been to avoid pulling in a package for something
this small and static. Falls back to a plain text banner when the terminal
is too narrow for the block-letter art (it's 79 columns wide) or when
stdout isn't a terminal at all (piped output, log files -- no point
spending 8 lines of noise there).
"""

from __future__ import annotations

import shutil
import sys

_FONT: dict[str, list[str]] = {
    "N": [
        "███╗   ██╗",
        "████╗  ██║",
        "██╔██╗ ██║",
        "██║╚██╗██║",
        "██║ ╚████║",
        "╚═╝  ╚═══╝",
    ],
    "O": [
        " ██████╗ ",
        "██╔═══██╗",
        "██║   ██║",
        "██║   ██║",
        "╚██████╔╝",
        " ╚═════╝ ",
    ],
    "W": [
        "██╗    ██╗",
        "██║    ██║",
        "██║ █╗ ██║",
        "██║███╗██║",
        "╚███╔███╔╝",
        " ╚══╝╚══╝ ",
    ],
    "R": [
        "██████╗ ",
        "██╔══██╗",
        "██████╔╝",
        "██╔══██╗",
        "██║  ██║",
        "╚═╝  ╚═╝",
    ],
    "E": [
        "███████╗",
        "██╔════╝",
        "█████╗  ",
        "██╔══╝  ",
        "███████╗",
        "╚══════╝",
    ],
    "C": [
        " ██████╗",
        "██╔════╝",
        "██║     ",
        "██║     ",
        "╚██████╗",
        " ╚═════╝",
    ],
}

_WORD = "NOWRECON"
_TAGLINE = "subdomain recon console -- type `help` to get started"


def _block_art() -> str:
    lines = [" ".join(_FONT[ch][row] for ch in _WORD) for row in range(6)]
    return "\n".join(lines)


def render(version: str = "") -> str:
    """Builds the full banner text (block art + tagline), without printing
    it -- so callers (console startup, `banner`/`show banner`) can reuse it.
    Degrades to a plain text line when the terminal is narrower than the
    art (79 columns) or not a terminal at all.
    """
    art = _block_art()
    art_width = max(len(line) for line in art.splitlines())
    term_width = shutil.get_terminal_size(fallback=(80, 24)).columns
    is_tty = sys.stdout.isatty()

    if not is_tty or term_width < art_width:
        plain = f"== NoWRecon{f' {version}' if version else ''} =="
        return f"{plain}\n{_TAGLINE}"

    tagline = _TAGLINE.center(art_width)
    version_line = f"v{version}".center(art_width) if version else ""
    parts = [art, tagline]
    if version_line:
        parts.append(version_line)
    return "\n".join(parts)


def print_banner(version: str = "") -> None:
    print(render(version))
