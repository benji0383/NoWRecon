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
import ipaddress
import math
import os
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich import box

# Enable GNU readline when available: arrow keys, history and editable input.
try:  # pragma: no cover - platform dependent
    import readline  # noqa: F401
except ImportError:  # Windows / minimal Python builds
    readline = None

from subscout.banner import print_banner
from subscout.core.pipeline import Mode
from subscout.runner import ScanSettings, run_scan_and_report

VERSION = "0.5"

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


def _parse_domain(raw: str) -> str:
    value = raw.strip().rstrip(".").lower()
    if not value or any(ch in value for ch in "/:@?#") or " " in value:
        raise ValueError("Enter a domain name, not a URL or arbitrary text.")
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("A domain name is required, not an IP address.")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain failed IDNA validation.") from exc
    labels = value.split(".")
    if len(labels) < 2 or len(value) > 253:
        raise ValueError("Enter a fully qualified domain name, for example example.com.")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_re.fullmatch(label) for label in labels):
        raise ValueError("The domain contains invalid characters or a label starts or ends with a hyphen.")
    final_label = labels[-1]
    if len(final_label) < 2 or not (final_label.isalpha() or final_label.startswith("xn--")):
        raise ValueError("The final domain label looks invalid.")
    return value


def _parse_path(raw: str) -> Path:
    value = raw.strip()
    if not value:
        raise ValueError("The path cannot be empty.")
    return Path(value).expanduser()


def _parse_opt_path(raw: str) -> Path | None:
    raw = raw.strip()
    return Path(raw).expanduser() if raw and raw.lower() not in ("none", "(default)", "-") else None


def _parse_opt_str(raw: str) -> str | None:
    raw = raw.strip()
    return raw if raw and raw.lower() not in ("none", "(not set)", "(default)", "-") else None


def _parse_float(raw: str) -> float:
    value = float(raw.strip())
    if not math.isfinite(value):
        raise ValueError("Enter a finite number. NaN and infinity are not allowed.")
    return value


def _parse_int(raw: str) -> int:
    return int(raw.strip())


def _validate_option(name: str, value: object, settings: ScanSettings | None = None) -> object:
    """Semantic validation shared by `set`, setup prompts and pre-run checks."""
    if name == "DOMAIN":
        return _parse_domain(str(value))
    if name == "PTR_PREFIX" and not 8 <= int(value) <= 32:
        raise ValueError("PTR_PREFIX must be between 8 and 32.")
    if name in {"DNS_RATE", "IP_RATE"}:
        number = float(value)
        upper = 100000.0 if name == "DNS_RATE" else 1000.0
        if not math.isfinite(number) or not 0 < number <= upper:
            raise ValueError(f"{name} must be greater than 0 and no greater than {upper:g}.")
    if name == "CONNECT_TIMEOUT":
        number = float(value)
        if not math.isfinite(number) or not 0.1 <= number <= 120:
            raise ValueError("CONNECT_TIMEOUT must be between 0.1 and 120 seconds.")
    if name in {"OUT_DIR", "DB"}:
        path = Path(value).expanduser()
        if path.exists() and path.is_file() and name == "OUT_DIR":
            raise ValueError("OUT_DIR points to a file. A directory is required.")
        parent = path if name == "OUT_DIR" and path.exists() else path.parent
        if not parent.exists() or not parent.is_dir():
            raise ValueError(f"Parent directory does not exist: {parent}")
        if name == "DB" and path.exists() and path.is_dir():
            raise ValueError("DB points to a directory. A database file is required.")
        return path
    if name == "WORDLIST" and value is not None:
        path = Path(value).expanduser()
        if not path.exists() or not path.is_file():
            raise ValueError(f"Wordlist file not found: {path}")
        if not path.stat().st_size:
            raise ValueError("The wordlist file is empty.")
        return path
    if name == "USER_AGENT" and value is not None:
        if len(str(value)) < 8 or any(ord(ch) < 32 for ch in str(value)):
            raise ValueError("User-Agent is too short or contains control characters.")
    return value


def _ask_validated(prompt: str, default: str, parser, option: str, settings: ScanSettings):
    """Keep asking after typos; never crash the setup wizard on bad input."""
    while True:
        raw = _ask(prompt, default)
        try:
            value = parser(raw)
            return _validate_option(option, value, settings)
        except (ValueError, TypeError, OSError) as exc:
            Console(color_system=None).print(f"  [bold]Invalid input:[/] {exc}")
            Console(color_system=None).print("  Please enter a valid value. Nothing has been changed.")

def _parse_bucket_mode(raw: str) -> str:
    value = raw.strip().lower()
    if value not in {"fast", "normal", "thorough"}:
        raise ValueError("expected fast, normal or thorough")
    return value


def _parse_vhost_enabled(raw: str) -> bool:
    return _parse_bool(raw)


def _display(value: object) -> str:
    """How a value prints back after `set`/`unset` -- Mode is a str Enum,
    and depending on the Python version its own str() can render as
    'Mode.ACTIVE' instead of the plain value, so enums get `.value`
    explicitly rather than relying on str() doing the right thing.
    """
    return value.value if isinstance(value, Mode) else str(value)


_SETTERS = {
    "DOMAIN": ("domain", _parse_domain),
    "MODE": ("mode", _parse_mode),
    "OUT_DIR": ("out_dir", _parse_path),
    "WORDLIST": ("wordlist", _parse_opt_path),
    "DB": ("db", _parse_path),
    "PTR_PREFIX": ("ptr_prefix", _parse_int),
    "VHOST_PROBING": ("no_vhost", lambda raw: not _parse_vhost_enabled(raw)),
    "NO_VHOST": ("no_vhost", _parse_bool),  # legacy alias
    "DNS_RATE": ("dns_rate", _parse_float),
    "IP_RATE": ("ip_rate", _parse_float),
    "EXPAND_ORG": ("expand_org", _parse_bool),
    "EXPAND_MODE": ("expand_mode", _parse_mode),
    "BUCKETS": ("buckets", _parse_bool),
    "BUCKET_MODE": ("bucket_mode", _parse_bucket_mode),
    "DEEP_MUTATION": ("deep_brute", _parse_bool),
    "DEEP_BRUTE": ("deep_brute", _parse_bool),  # legacy / CLI-compatible alias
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
    prompt_text = Text()
    prompt_text.append("◆ ", style="bold")
    prompt_text.append(prompt, style="bold")
    prompt_text.append(suffix, style="dim")
    prompt_text.append(": ")
    raw = Console(color_system=None).input(prompt_text).strip()
    return raw if raw else (default or "")


class NoWReconConsole(cmd.Cmd):
    intro = ""  # banner is printed explicitly in launch(), not via cmd's own intro
    prompt = "nowrecon > "

    def __init__(self, settings: ScanSettings | None = None):
        super().__init__()
        self.settings = settings or ScanSettings()
        self._rich = Console(color_system=None)
        self._update_prompt()

    def _update_prompt(self) -> None:
        target = self.settings.domain or "no-domain"
        if readline is not None and sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
            # readline must be told which prompt bytes do not occupy screen columns.
            self.prompt = (
                f"\001\033[1m\002NoWRecoN\001\033[0m\002 "
                f"({target}) > "
            )
        else:
            self.prompt = f"NoWRecoN ({target}) > "

    # -- guided setup -----------------------------------------------------

    def guided_setup(self) -> None:
        """Runs once at console startup: pick a mode, then pick that
        mode's default preset or walk through every setting by hand. This
        is the "в самом начале у юзера спрашивается мод... или касомные
        настройки" flow -- it's just a convenience that pre-fills
        `self.settings`, every value it sets can still be changed
        afterwards with plain `set` commands.
        """
        self._rich.print(Panel(
            "[bold]CONFIGURE SCAN[/]\nChoose a discovery profile. You can change every option later with `set`.",
            border_style="", box=box.ROUNDED,
        ))
        mode_table = Table(box=box.SIMPLE_HEAVY, show_header=False, border_style="")
        mode_table.add_column("PROFILE", style="bold", no_wrap=True)
        mode_table.add_column("DESCRIPTION", style="")
        mode_table.add_row("1 · PASSIVE", "OSINT, CT logs and passive DNS. No direct target probing.")
        mode_table.add_row("2 · ACTIVE", "Adds brute force and DNS permutations.")
        mode_table.add_row("3 · DEEP", "TLS, HTTP crawl, PTR, VHost, cloud buckets and deep mutations.")
        mode_table.add_row("4 · CUSTOM", "Configure every setting manually.")
        self._rich.print(mode_table)
        mode_map = {"1": "passive", "2": "active", "3": "deep", "4": "custom"}
        while True:
            entered = _ask("Mode (1-4 or passive/active/deep/custom)", "3").strip().lower()
            choice = mode_map.get(entered, entered)
            if choice in {"passive", "active", "deep", "custom"}:
                break
            self._rich.print("  [bold]Invalid choice.[/] Please select 1, 2, 3, or 4.")

        if self.settings.domain:
            self.settings.domain = _ask_validated(
                "Target root domain", self.settings.domain, _parse_domain, "DOMAIN", self.settings
            )
        else:
            self.settings.domain = _ask_validated(
                "Target root domain", "", _parse_domain, "DOMAIN", self.settings
            )

        if choice == "custom":
            self._custom_setup()
            self._update_prompt()
            return

        while True:
            preset_choice = _ask(
                f"Use '{choice}' preset defaults or configure manually? (preset/custom)", "preset"
            ).strip().lower()
            if preset_choice in {"preset", "p", "custom", "c"}:
                break
            self._rich.print("  [bold]Invalid choice.[/] Please enter `preset` or `custom`.")
        if preset_choice.strip().lower().startswith("c"):
            self._custom_setup(base_mode=choice)
            self._update_prompt()
            return

        for field, value in _PRESETS[choice].items():
            setattr(self.settings, field, value)
        print(f"  Using '{choice}' preset. Run `show options` to review, `run` to start, or `set OPTION value` to tweak.")
        self._update_prompt()

    def _custom_setup(self, base_mode: str | None = None) -> None:
        """Validated wizard: typos repeat only the current question."""
        if base_mode and base_mode in _PRESETS:
            for field, value in _PRESETS[base_mode].items():
                setattr(self.settings, field, value)

        print("\nManual configuration -- Enter keeps the displayed default.")
        s = self.settings
        s.mode = _ask_validated("MODE (passive/active/deep)", s.mode.value, _parse_mode, "MODE", s)
        s.out_dir = _ask_validated("OUT_DIR", str(s.out_dir), _parse_path, "OUT_DIR", s)
        s.db = _ask_validated("DB", str(s.db), _parse_path, "DB", s)
        s.ptr_prefix = _ask_validated("PTR_PREFIX (8-32)", str(s.ptr_prefix), _parse_int, "PTR_PREFIX", s)
        vhost = _ask_validated("VHOST PROBING (on/off)", "off" if s.no_vhost else "on",
                               _parse_vhost_enabled, "VHOST_PROBING", s)
        s.no_vhost = not vhost
        s.dns_rate = _ask_validated("DNS_RATE (>0, max 100000)", str(s.dns_rate),
                                    _parse_float, "DNS_RATE", s)
        s.ip_rate = _ask_validated("IP_RATE (>0, max 1000)", str(s.ip_rate),
                                   _parse_float, "IP_RATE", s)
        s.expand_org = _ask_validated(
            "EXPAND_ORG -- scan sibling org domains (true/false)", str(s.expand_org),
            _parse_bool, "EXPAND_ORG", s
        )
        if s.expand_org:
            s.expand_mode = _ask_validated("EXPAND_MODE", s.expand_mode.value,
                                           _parse_mode, "EXPAND_MODE", s)
        s.buckets = _ask_validated("BUCKET SCAN (on/off)", str(s.buckets), _parse_bool, "BUCKETS", s)
        s.bucket_mode = _ask_validated("BUCKET DEPTH (fast/normal/thorough)", s.bucket_mode,
                                       _parse_bucket_mode, "BUCKET_MODE", s)
        s.deep_brute = _ask_validated("DEEP MUTATION (on/off)", str(s.deep_brute),
                                      _parse_bool, "DEEP_MUTATION", s)
        s.github_token = _ask("GITHUB_TOKEN (blank for none)", s.github_token or "") or None
        s.nsec_walk = _ask_validated("NSEC_WALK (true/false)", str(s.nsec_walk),
                                     _parse_bool, "NSEC_WALK", s)
        s.user_agent = _ask_validated(
            "CUSTOM USER-AGENT (blank = default)", s.user_agent or "",
            _parse_opt_str, "USER_AGENT", s
        )
        if s.user_agent:
            s.random_user_agent = False
            print("  Custom User-Agent selected; random User-Agent disabled.")
        else:
            s.random_user_agent = _ask_validated(
                "RANDOMIZE USER-AGENT? (yes/no)", "yes" if s.random_user_agent else "no",
                _parse_bool, "RANDOM_USER_AGENT", s
            )
        s.verbose = _ask_validated("VERBOSE (true/false)", str(s.verbose), _parse_bool, "VERBOSE", s)
        s.debug = _ask_validated("DEBUG (true/false)", str(s.debug), _parse_bool, "DEBUG", s)
        s.connect_timeout = _ask_validated(
            "CONNECT_TIMEOUT (0.1-120 seconds)", str(s.connect_timeout),
            _parse_float, "CONNECT_TIMEOUT", s
        )
        print("  Configuration saved. Run `show options` to review, `run` to start.")

    def _validate_current_settings(self) -> None:
        if not self.settings.domain:
            raise ValueError("DOMAIN is not set. Run `set DOMAIN example.com` first.")
        checks = {
            "DOMAIN": self.settings.domain,
            "OUT_DIR": self.settings.out_dir,
            "DB": self.settings.db,
            "WORDLIST": self.settings.wordlist,
            "PTR_PREFIX": self.settings.ptr_prefix,
            "DNS_RATE": self.settings.dns_rate,
            "IP_RATE": self.settings.ip_rate,
            "CONNECT_TIMEOUT": self.settings.connect_timeout,
            "BUCKET_MODE": self.settings.bucket_mode,
        }
        for name, value in checks.items():
            _validate_option(name, value, self.settings)
        if self.settings.user_agent:
            _validate_option("USER_AGENT", self.settings.user_agent, self.settings)
            if self.settings.random_user_agent:
                raise ValueError("CUSTOM USER-AGENT and RANDOMIZE USER-AGENT cannot both be enabled.")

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
            value = _validate_option(name, value, self.settings)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            self._rich.print(
                f"[bold]Invalid value for {name}:[/] "
                f"{exc}"
            )
            self._rich.print("Setting unchanged. Please check the value and try again.")
            return
        setattr(self.settings, attr, value)
        if name == "USER_AGENT" and value:
            self.settings.random_user_agent = False
        elif name == "RANDOM_USER_AGENT" and value:
            self.settings.user_agent = None
        self._update_prompt()
        if name == "VHOST_PROBING":
            shown = "enabled" if not self.settings.no_vhost else "disabled"
        else:
            shown = _display(getattr(self.settings, attr))
        print(f"{name} => {shown}")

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
        shown = "enabled" if name == "VHOST_PROBING" else _display(default_value)
        print(f"{name} => {shown}")

    def do_show(self, arg: str) -> None:
        """show options -- list every setting and its current value."""
        what = arg.strip().lower()
        if what in ("", "options"):
            rows = self.settings.describe()
            table = Table(
                title="NoWRecon · Scan Configuration",
                box=box.ROUNDED,
                header_style="bold",
                border_style="",
                show_lines=False,
                expand=True,
            )
            table.add_column("OPTION", style="bold", no_wrap=True)
            table.add_column("CURRENT VALUE", style="bold", max_width=28)
            table.add_column("DESCRIPTION", style="")
            for name, value, desc in rows:
                table.add_row(name, value, desc)
            self._rich.print()
            self._rich.print(table)
            self._rich.print()
        elif what == "banner":
            print_banner(VERSION)
        else:
            print("usage: show options | show banner")

    def do_run(self, _arg: str) -> None:
        """Run a scan, validate settings, then offer AI and Obsidian exports."""
        try:
            self._validate_current_settings()
        except (ValueError, TypeError, OSError) as exc:
            self._rich.print(
                f"[bold]Invalid configuration:[/] {exc}"
            )
            self._rich.print("Scan not started. Correct the setting and run `run` again.")
            return

        print("\n  Starting scan. The console returns here when it finishes.\n")
        try:
            outcome = run_scan_and_report(self.settings)

            ai_answer = _ask("Create an AI-readable export? (yes/no)", "yes").strip().lower()
            if ai_answer in {"y", "yes", "да", "д"}:
                while True:
                    ai_format = _ask("AI export format (json/markdown/both)", "both").strip().lower()
                    if ai_format in {"json", "markdown", "both"}:
                        break
                    self._rich.print(
                        "[bold]Invalid choice.[/] "
                        "Please select json, markdown, or both."
                    )
                from subscout.storage.ai_export import export_ai
                ai_paths = export_ai(outcome, self.settings.out_dir, ai_format)
                outcome.ai_export_paths = ai_paths
                self._rich.print("[bold]AI export written:[/]")
                for path in ai_paths:
                    self._rich.print(f"  {path}")

            obsidian_answer = _ask("Also export this scan to an Obsidian vault? (yes/no)", "no").strip().lower()
            if obsidian_answer in {"y", "yes", "да", "д"}:
                default_vault = str(Path.home() / "Documents" / "Obsidian")
                while True:
                    vault_raw = _ask("Path to existing Obsidian vault", default_vault)
                    vault = Path(vault_raw).expanduser()
                    if vault.exists() and vault.is_dir():
                        break
                    self._rich.print(
                        f"[bold]Vault folder not found:[/] {vault}"
                    )
                    self._rich.print("Enter an existing Obsidian vault path, or type `no` to skip.")
                    if vault_raw.strip().lower() == "no":
                        vault = None
                        break
                if vault is not None:
                    from subscout.storage.obsidian_export import export_obsidian
                    export_path = export_obsidian(outcome, vault)
                    self._rich.print(f"[bold]Obsidian export created:[/] {export_path}")
        except KeyboardInterrupt:
            print("\n  Scan interrupted. Back to NoWRecon console.")
        except Exception as exc:  # a scan failing must never kill the console itself
            self._rich.print(f"\n[bold]Scan failed:[/] {type(exc).__name__}: {exc}")
        finally:
            print("\n  Scan session ended. Type `help` for commands.\n")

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
        table = Table(title="NoWRecon · Console Commands", box=box.ROUNDED,
                      header_style="bold", border_style="",
                      expand=True)
        table.add_column("COMMAND", style="bold", no_wrap=True)
        table.add_column("WHAT IT DOES", style="")
        for command, description in [
            ("setup", "Guided scan profile and configuration"),
            ("show options", "Show all current settings"),
            ("set OPTION VALUE", "Change a setting"),
            ("unset OPTION", "Restore a setting default"),
            ("run / scan", "Run the configured scan"),
            ("banner", "Print the spider banner again"),
            ("exit / quit", "Close NoWRecon"),
        ]:
            table.add_row(command, description)
        self._rich.print(table)
        self._rich.print("During a scan, Enter skips the current stage. Afterward the normal prompt returns.")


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
