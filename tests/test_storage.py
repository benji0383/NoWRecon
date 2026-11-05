import json

from subscout.core.models import Confidence, Host
from subscout.storage.exporters import export_csv, export_json, export_txt
from subscout.storage.sqlite_store import Store


def _host(name, ip, confidence=Confidence.CONFIRMED):
    h = Host(name=name)
    h.ips.add(ip)
    h.confidence = confidence
    return h


def test_diff_latest_reports_new_and_missing(tmp_path):
    store = Store(tmp_path / "test.db")

    run1 = store.start_run("example.com", "deep")
    store.save_hosts(run1, [_host("api.example.com", "1.1.1.1"), _host("www.example.com", "2.2.2.2")])
    store.finish_run(run1)

    run2 = store.start_run("example.com", "deep")
    store.save_hosts(run2, [_host("api.example.com", "1.1.1.1"), _host("new.example.com", "3.3.3.3")])
    store.finish_run(run2)

    new, missing = store.diff_latest("example.com")
    assert new == {"new.example.com"}
    assert missing == {"www.example.com"}
    store.close()


def test_diff_latest_none_on_first_run(tmp_path):
    store = Store(tmp_path / "test.db")
    run1 = store.start_run("example.com", "deep")
    store.save_hosts(run1, [_host("api.example.com", "1.1.1.1")])
    store.finish_run(run1)
    assert store.diff_latest("example.com") is None
    store.close()


def test_exporters_round_trip(tmp_path):
    hosts = [_host("api.example.com", "1.1.1.1"), _host("new.example.com", "3.3.3.3")]

    export_json(hosts, tmp_path / "out.json")
    data = json.loads((tmp_path / "out.json").read_text())
    assert {d["name"] for d in data} == {"api.example.com", "new.example.com"}

    export_txt(hosts, tmp_path / "out.txt")
    lines = (tmp_path / "out.txt").read_text().strip().splitlines()
    assert lines == ["api.example.com", "new.example.com"]

    export_csv(hosts, tmp_path / "out.csv")
    csv_text = (tmp_path / "out.csv").read_text()
    assert "api.example.com" in csv_text
    assert "new.example.com" in csv_text
