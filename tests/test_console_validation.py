from __future__ import annotations

from pathlib import Path

import pytest

from subscout.console import (
    NoWReconConsole, _parse_domain, _parse_float, _validate_option,
)
from subscout.runner import ScanSettings


def test_domain_validation_normalizes_and_rejects_bad_values():
    assert _parse_domain("Example.COM.") == "example.com"
    for bad in ("not a domain", "https://example.com", "localhost", "999.2.3.4", "-bad.com"):
        with pytest.raises(ValueError):
            _parse_domain(bad)


def test_non_finite_and_out_of_range_values_rejected():
    for bad in ("nan", "inf", "-inf"):
        with pytest.raises(ValueError):
            _parse_float(bad)
    settings = ScanSettings()
    for name, value in (
        ("DNS_RATE", -1),
        ("IP_RATE", 0),
        ("CONNECT_TIMEOUT", -2),
        ("CONNECT_TIMEOUT", 999),
        ("PTR_PREFIX", 99),
    ):
        with pytest.raises(ValueError):
            _validate_option(name, value, settings)


def test_set_invalid_value_keeps_previous_value(capsys):
    settings = ScanSettings(domain="example.com")
    console = NoWReconConsole(settings)
    old = settings.dns_rate
    console.do_set("DNS_RATE -1")
    assert settings.dns_rate == old
    output = capsys.readouterr().out
    assert "Invalid value" in output
    assert "Setting unchanged" in output


def test_setup_repeats_bad_boolean_instead_of_crashing(monkeypatch, capsys):
    settings = ScanSettings(domain="example.com")
    console = NoWReconConsole(settings)
    answers = iter([
        "deep", "example.com", "custom",
        "deep", "./out", "./db.sqlite", "24",
        "tru", "on", "200", "5", "false",
        "on", "normal", "on", "", "false",
        "", "false", "false", "false", "3",
    ])
    prompts = []

    def fake_ask(prompt, default=None):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("subscout.console._ask", fake_ask)
    console.guided_setup()
    output = capsys.readouterr().out
    assert "Invalid input" in output
    assert settings.no_vhost is False
    assert settings.domain == "example.com"


def test_run_refuses_invalid_settings_before_starting(monkeypatch, capsys):
    settings = ScanSettings(domain="bad domain")
    console = NoWReconConsole(settings)
    called = False

    def fail_if_called(_):
        nonlocal called
        called = True

    monkeypatch.setattr("subscout.console.run_scan_and_report", fail_if_called)
    console.do_run("")
    assert not called
    assert "Invalid configuration" in capsys.readouterr().out
