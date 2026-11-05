"""NoWRecon's persistent interactive console -- the msfconsole-style
front end: launches once, shows the banner, then stays open across as
many scans as the operator wants to run (`set X`, `show options`, `run`,
repeat), instead of exiting after one scan the way a plain wizard would.

Built on the standard-library `cmd.Cmd` -- no extra dependency for
something this small, matching the rest of this project's stance on
dependencies.

Tor/bridge support is intentionally NOT part of this console yet (it's
being built in a later round) -- there is no TOR-related option, flag or
command here on purpose.
"""

from __future__ import annotations

import cmd
from pathlib import Path

from subscout.banner import print_banner
from subscout.core.pipeline import Mode
from subscout.runner import ScanSettings, run_scan_and_report

VERSION = "0.2"

_BOOL_TRUE = {"true", "1", "yes", "y", "on"}
_BOOL_FALSE = {"false", "0", "no", "n", "off"}

# Every settable option, mapped to how to parse a `set OPTION value` string
# into the right type on ScanSettings. Kept as simple (attr, parser) pairs
# rather than hand-rolled if/elif chains in do_set, so adding a new
# ScanSettings field later is a one-line addition here.
_MODE_FIELDS = {"MODE", "EXPAND_MODE"}


def _parse_mode(raw: str) -> Mode:
    return Mode(raw.strip().lower())


def _parse_bool(raw: str) -> bool:
    low = raw.strip().lower()
    if low in _BOOL_TRUE:
        return True
    if low in _BOOL_FALSE:
        return False
    raise ValueError(f"expected true/false, got {raw!r}")


def _parse_path(raw: str) -> Path:
    return Path(raw.strip())


def _parse_opt_path(raw: str) -> Path | None:
    raw = raw.strip()
    return Path(raw) if raw and raw.lower() not in ("none", "(default)", "-") else None


def _parse_opt_str(raw: str) -> str | None:
    raw = raw.strip()
    return raw if raw and raw.lower() not in ("none", "(not set)", "(default)", "-") else None


def _parse_float(raw: str) -> float:
    return float(raw.strip())


def _parse_int(raw: str) -> int:
    return int(raw.strip())


def _display(value: object) -> str:
    """How a value prints back after `set`/`unset` -- Mode is a str Enum,
    and depending on the Python version its own str() can render as
    'Mode.ACTIVE' instead of the plain value, so enums get `.value`
    explicitly rather than relying on str() doing the right thing.
    """
    return value.value if isinstance(value, Mode) else str(value)


_SETTERS = {
    "DOMAIN": ("domain", str),
    "MODE": ("mode", _parse_mode),
    "OUT_DIR": ("out_dir", _parse_path),
    "WORDLIST": ("wordlist", _parse_opt_path),
    "DB": ("db", _parse_path),
    "PTR_PREFIX": ("ptr_prefix", _parse_int),
    "NO_VHOST": ("no_vhost", _parse_bool),
    "DNS_RATE": ("dns_rate", _parse_float),
    "IP_RATE": ("ip_rate", _parse_float),
    "EXPAND_ORG": ("expand_org", _parse_bool),
    "EXPAND_MODE": ("expand_mode", _parse_mode),
    "BUCKETS": ("buckets", _parse_bool),
    "DEEP_BRUTE": ("deep_brute", _parse_bool),
    "GITHUB_TOKEN": ("github_token", _parse_opt_str),
    "NSEC_WALK": ("nsec_walk", _parse_bool),
    "USER_AGENT": ("user_agent", _parse_opt_str),
    "RANDOM_USER_AGENT": ("random_user_agent", _parse_bool),
    "VERBOSE": ("verbose", _parse_bool),
    "DEBUG": ("debug", _parse_bool),
    "CONNECT_TIMEOUT": ("connect_timeout", _parse_float),
}

# Per-mode presets for the guided setup flow -- bundles of settings, not a
# full ScanSettings (DOMAIN/OUT_DIR/DB etc. stay whatever they already are).
# EXPAND_ORG is deliberately never turned on by a preset: evidence of
# common ownership from the org graph is not the same thing as
# authorization to scan a sibling domain, so that stays an explicit,
# separate opt-in regardless of which preset is picked.
_PRESETS: dict[str, dict[str, object]] = {
    "passive": {
        "mode": Mode.PASSIVE,
        "buckets": False,
        "deep_brute": False,
        "nsec_walk": False,
    },
    "active": {
        "mode": Mode.ACTIVE,
        "buckets": False,
        "deep_brute": False,
        "nsec_walk": False,
    },
    "deep": {
        "mode": Mode.DEEP,
        "buckets": True,
        "deep_brute": True,
        "nsec_walk": False,
    },
}


def _ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    raw = input(f"{prompt}{suffix}: ").strip()
    return raw if raw else (default or "")


class NoWReconConsole(cmd.Cmd):
    intro = ""  # banner is printed explicitly in launch(), not via cmd's own intro
    prompt = "nowrecon > "

    def __init__(self, settings: ScanSettings | None = None):
        super().__init__()
        self.settings = settings or ScanSettings()
        self._update_prompt()

    def _update_prompt(self) -> None:
        target = self.settings.domain or "no-domain"
        self.prompt = f"nowrecon ({target}) > "

    # -- guided setup -----------------------------------------------------

    def guided_setup(self) -> None:
        """Runs once at console startup: pick a mode, then pick that
        mode's default preset or walk through every setting by hand. This
        is the "в самом начале у юзера спрашивается мод... или касомные
        настройки" flow -- it's just a convenience that pre-fills
        `self.settings`, every value it sets can still be changed
        afterwards with plain `set` commands.
        """
        print("\nLet's set up this scan. Pick a mode:")
        print("  1) passive  -- OSINT/CT-log/passive-DNS only, no direct probing of the target")
        print("  2) active   -- adds brute force + permutations (direct DNS against the target)")
        print("  3) deep     -- adds TLS/HTTP/crawl/PTR/vhost correlation, buckets, deep-brute")
        print("  4) custom   -- configure every setting by hand")
        choice = _ask("Mode", "3")
        mode_map = {"1": "passive", "2": "active", "3": "deep", "4": "custom"}
        choice = mode_map.get(choice, choice.strip().lower())

        domain = _ask("Target root domain", self.settings.domain or None)
        if domain:
            self.settings.domain = domain

        if choice == "custom":
            self._custom_setup()
            self._update_prompt()
            return

        if choice not in _PRESETS:
            print(f"  (unrecognized choice {choice!r}, defaulting to deep)")
            choice = "deep"

        preset_choice = _ask(f"Use the '{choice}' preset defaults, or configure manually? [preset/custom]", "preset")
        if preset_choice.strip().lower().startswith("c"):
            self._custom_setup(base_mode=choice)
            self._update_prompt()
            return

        for field, value in _PRESETS[choice].items():
            setattr(self.settings, field, value)
        print(f"  Using '{choice}' preset. Run `show options` to review, `run` to start, or `set OPTION value` to tweak.")
        self._update_prompt()

    def _custom_setup(self, base_mode: str | None = None) -> None:
        """Walks every tunable setting with the current value (or the
        chosen preset's value) as the default -- Enter accepts it.
        """
        if base_mode and base_mode in _PRESETS:
            for field, value in _PRESETS[base_mode].items():
                setattr(self.settings, field, value)

        print("\nManual configuration -- press Enter to keep the default shown in [brackets].")
        s = self.settings
        s.mode = _parse_mode(_ask("MODE (passive/active/deep)", s.mode.value))
        s.out_dir = _parse_path(_ask("OUT_DIR", str(s.out_dir)))
        s.db = _parse_path(_ask("DB", str(s.db)))
        s.ptr_prefix = _parse_int(_ask("PTR_PREFIX", str(s.ptr_prefix)))
        s.no_vhost = _parse_bool(_ask("NO_VHOST (true/false)", str(s.no_vhost)))
        s.dns_rate = _parse_float(_ask("DNS_RATE", str(s.dns_rate)))
        s.ip_rate = _parse_float(_ask("IP_RATE", str(s.ip_rate)))
        s.expand_org = _parse_bool(_ask("EXPAND_ORG -- also SCAN sibling org domains, not just list them (true/false)", str(s.expand_org)))
        if s.expand_org:
            s.expand_mode = _parse_mode(_ask("EXPAND_MODE", s.expand_mode.value))
        s.buckets = _parse_bool(_ask("BUCKETS (true/false)", str(s.buckets)))
        s.deep_brute = _parse_bool(_ask("DEEP_BRUTE (true/false)", str(s.deep_brute)))
        s.github_token = _parse_opt_str(_ask("GITHUB_TOKEN (blank for none)", s.github_token or ""))
        s.nsec_walk = _parse_bool(_ask("NSEC_WALK (true/false)", str(s.nsec_walk)))
        s.user_agent = _parse_opt_str(_ask("USER_AGENT (blank for default)", s.user_agent or ""))
        s.random_user_agent = _parse_bool(_ask("RANDOM_USER_AGENT (true/false)", str(s.random_user_agent)))
        s.verbose = _parse_bool(_ask("VERBOSE (true/false)", str(s.verbose)))
        s.debug = _parse_bool(_ask("DEBUG -- show per-host source attribution (true/false)", str(s.debug)))
        s.connect_timeout = _parse_float(
            _ask("CONNECT_TIMEOUT -- per-port timeout (sec) for the fallback TCP-connect scan", str(s.connect_timeout))
        )
        print("  Configuration saved. Run `show options` to review, `run` to start.")

    # -- commands -----------------------------------------------------------

    def do_setup(self, _arg: str) -> None:
        """setup -- re-run the guided mode/preset-vs-custom configuration flow."""
        self.guided_setup()

    def do_set(self, arg: str) -> None:
        """set OPTION VALUE -- change one setting, e.g. `set MODE active`."""
        parts = arg.split(None, 1)
        if len(parts) != 2:
            print("usage: set OPTION VALUE  (see `show options` for the list)")
            return
        name, raw_value = parts[0].upper(), parts[1]
        if name not in _SETTERS:
            print(f"unknown option {name!r} -- see `show options`")
            return
        attr, parser = _SETTERS[name]
        try:
            value = parser(raw_value)
        except (ValueError, KeyError) as exc:
            print(f"couldn't set {name}: {exc}")
            return
        setattr(self.settings, attr, value)
        self._update_prompt()
        print(f"{name} => {_display(getattr(self.settings, attr))}")

    def do_unset(self, arg: str) -> None:
        """unset OPTION -- reset one option back to its default."""
        name = arg.strip().upper()
        if name not in _SETTERS:
            print(f"unknown option {name!r} -- see `show options`")
            return
        attr, _parser = _SETTERS[name]
        default_value = getattr(ScanSettings(), attr)
        setattr(self.settings, attr, default_value)
        self._update_prompt()
        print(f"{name} => {_display(default_value)}")

    def do_show(self, arg: str) -> None:
        """show options -- list every setting and its current value."""
        what = arg.strip().lower()
        if what in ("", "options"):
            rows = self.settings.describe()
            name_w = max(len(r[0]) for r in rows)
            val_w = min(max(len(r[1]) for r in rows), 30)
            print(f"\n{'Name':<{name_w}}  {'Current Setting':<{val_w}}  Description")
            print("-" * (name_w + val_w + 14))
            for name, value, desc in rows:
                disp = value if len(value) <= val_w else value[: val_w - 1] + "…"
                print(f"{name:<{name_w}}  {disp:<{val_w}}  {desc}")
            print()
        elif what == "banner":
            print_banner(VERSION)
        else:
            print("usage: show options | show banner")

    def do_run(self, _arg: str) -> None:
        """run (or `scan`) -- execute a scan with the current settings."""
        if not self.settings.domain:
            print("DOMAIN isn't set -- `set DOMAIN example.com` first (or run `setup`).")
            return
        try:
            run_scan_and_report(self.settings)
        except KeyboardInterrupt:
            print("\n  interrupted -- back to the console.")
        except Exception as exc:  # a scan failing must never kill the console itself
            print(f"\nScan failed: {type(exc).__name__}: {exc}")

    do_scan = do_run

    def do_banner(self, _arg: str) -> None:
        """banner -- reprint the startup banner."""
        print_banner(VERSION)

    def do_exit(self, _arg: str) -> bool:
        """exit / quit -- leave the console."""
        print("bye.")
        return True

    do_quit = do_exit

    def do_EOF(self, _arg: str) -> bool:
        print()
        return self.do_exit(_arg)

    def emptyline(self) -> None:
        pass  # don't repeat the last command on a bare Enter (cmd's default)

    def default(self, line: str) -> None:
        print(f"unknown command: {line.split()[0] if line.split() else line!r} (try `help`)")

    def do_help(self, arg: str) -> None:
        if arg:
            super().do_help(arg)
            return
        print(
            "\nCommands:\n"
            "  setup                 guided mode/preset-vs-custom configuration\n"
            "  show options          list every setting and its current value\n"
            "  show banner           reprint the startup banner\n"
            "  set OPTION VALUE      change a setting, e.g. set MODE deep\n"
            "  unset OPTION          reset a setting to its default\n"
            "  run / scan            execute a scan with the current settings\n"
            "                        (press Enter at any time during a scan to skip the\n"
            "                        current stage and move on to the next one)\n"
            "  banner                reprint the startup banner\n"
            "  exit / quit           leave the console\n"
        )


def launch(initial_domain: str | None = None) -> None:
    print_banner(VERSION)
    settings = ScanSettings()
    if initial_domain:
        settings.domain = initial_domain
    console = NoWReconConsole(settings)
    console.guided_setup()
    try:
        console.cmdloop()
    except KeyboardInterrupt:
        print("\nbye.")
