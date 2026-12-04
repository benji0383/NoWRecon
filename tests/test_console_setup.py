from __future__ import annotations

from subscout.console import NoWReconConsole
from subscout.runner import ScanSettings


def test_custom_user_agent_skips_random_user_agent_question(monkeypatch):
    settings = ScanSettings()
    console = NoWReconConsole(settings)
    prompts = []
    answers = iter([
        "deep", "./out", "./db.sqlite", "24", "on", "200", "5",
        "false", "false", "normal", "false", "", "false",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
        "false", "false", "3",
    ])

    def fake_ask(prompt, default=None):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("subscout.console._ask", fake_ask)
    console._custom_setup()

    assert settings.user_agent.startswith("Mozilla/")
    assert settings.random_user_agent is False
    assert not any("RANDOMIZE USER-AGENT" in prompt for prompt in prompts)


def test_vhost_setting_uses_positive_language():
    settings = ScanSettings()
    console = NoWReconConsole(settings)
    console.do_set("VHOST_PROBING off")
    assert settings.no_vhost is True
    console.do_set("VHOST_PROBING on")
    assert settings.no_vhost is False
