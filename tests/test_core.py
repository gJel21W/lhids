import json

import pytest

from lhids import core


def make_config(tmp_path):
    """Возвращает конфиг для тестов."""
    return {
        "files": ["www/index.php"],
        "logs": ["logs/access.log"],
        "interval_seconds": 5,
        "state_dir": str(tmp_path / "state"),
        "baseline_file": "baseline.json",
        "offset_file": "offsets.json",
        "notifier": {"backend": "console"},
        "telegram": {"bot_token": "", "chat_id": ""},
    }


def save_config(tmp_path, config):
    """Сохраняет конфиг в файл и возвращает путь."""
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    return str(config_path)


def stop_sleep(seconds):
    """Прерывает бесконечный цикл в тесте."""
    raise KeyboardInterrupt


def test_load_config_ok(tmp_path):
    config = make_config(tmp_path)
    loaded = core.load_config(save_config(tmp_path, config))
    assert loaded["files"] == ["www/index.php"]
    assert loaded["interval_seconds"] == 5


def test_load_config_without_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        core.load_config(str(tmp_path / "no-such.json"))


def test_load_config_broken_json(tmp_path):
    config_path = tmp_path / "broken.json"
    config_path.write_text("{это не json", encoding="utf-8")
    with pytest.raises(ValueError):
        core.load_config(str(config_path))


def test_load_config_without_key(tmp_path):
    config = make_config(tmp_path)
    del config["logs"]
    with pytest.raises(ValueError):
        core.load_config(save_config(tmp_path, config))


def test_make_event_fim():
    event = core.make_event(
        "fim", "file_modified", "WARNING", "www/index.php", "хэш изменился"
    )
    assert event["source"] == "fim"
    assert event["line_number"] is None
    assert event["timestamp"] != ""
    assert len(event) == 7


def test_make_event_log():
    event = core.make_event(
        "log",
        "sqli",
        "CRITICAL",
        "logs/access.log",
        "union select",
        line_number=42,
    )
    assert event["line_number"] == 42
    assert event["severity"] == "CRITICAL"


def test_make_event_bad_source():
    with pytest.raises(ValueError):
        core.make_event("web", "sqli", "CRITICAL", "logs/a.log", "x")


def test_run_checks_sends_events(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    events = []
    changes = [
        {
            "change_type": "modified",
            "file_path": "www/index.php",
            "old_hash": "AAAAAAAA",
            "new_hash": "BBBBBBBB",
        }
    ]
    matches = [
        {
            "log_path": "logs/access.log",
            "line_number": 7,
            "attack_type": "sqli",
            "raw_line": "union select 1",
        }
    ]
    monkeypatch.setattr(core, "check_integrity", lambda files, path: changes)
    monkeypatch.setattr(core, "check_logs", lambda logs, path: matches)
    monkeypatch.setattr(
        core, "notify", lambda event, config: events.append(event)
    )

    core.run_checks(config)

    assert len(events) == 2
    assert events[0]["event_type"] == "file_modified"
    assert events[0]["severity"] == "WARNING"
    assert events[1]["event_type"] == "sqli"
    assert events[1]["line_number"] == 7


def test_run_checks_fim_error_does_not_stop_logs(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    events = []
    matches = [
        {
            "log_path": "logs/access.log",
            "line_number": 1,
            "attack_type": "xss",
            "raw_line": "GET /?q=<script>alert(1)</script>",
        }
    ]

    def broken_integrity(files, path):
        raise RuntimeError("fim упал")

    monkeypatch.setattr(core, "check_integrity", broken_integrity)
    monkeypatch.setattr(core, "check_logs", lambda logs, path: matches)
    monkeypatch.setattr(
        core, "notify", lambda event, config: events.append(event)
    )

    core.run_checks(config)

    assert len(events) == 1
    assert events[0]["event_type"] == "xss"
    assert events[0]["severity"] == "CRITICAL"


def test_run_checks_maps_log_attack_types(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    events = []
    matches = [
        {
            "log_path": "logs/access.log",
            "line_number": 1,
            "attack_type": "xss",
            "raw_line": "GET /?q=<script>alert(1)</script>",
        },
        {
            "log_path": "logs/access.log",
            "line_number": 2,
            "attack_type": "command_injection",
            "raw_line": "GET /?q=test; whoami",
        },
        {
            "log_path": "logs/access.log",
            "line_number": 3,
            "attack_type": "path_traversal",
            "raw_line": "GET /../../etc/passwd",
        },
    ]
    monkeypatch.setattr(core, "check_integrity", lambda files, path: [])
    monkeypatch.setattr(core, "check_logs", lambda logs, path: matches)
    monkeypatch.setattr(
        core, "notify", lambda event, config: events.append(event)
    )

    core.run_checks(config)

    assert [event["event_type"] for event in events] == [
        "xss",
        "command_injection",
        "path_traversal",
    ]
    assert all(event["severity"] == "CRITICAL" for event in events)


def test_run_checks_unknown_attack_uses_default_severity(
    tmp_path, monkeypatch
):
    config = make_config(tmp_path)
    events = []
    matches = [
        {
            "log_path": "logs/access.log",
            "line_number": 1,
            "attack_type": "unknown_attack",
            "raw_line": "strange line",
        }
    ]
    monkeypatch.setattr(core, "check_integrity", lambda files, path: [])
    monkeypatch.setattr(core, "check_logs", lambda logs, path: matches)
    monkeypatch.setattr(
        core, "notify", lambda event, config: events.append(event)
    )

    core.run_checks(config)

    assert len(events) == 1
    assert events[0]["event_type"] == "unknown_attack"
    assert events[0]["severity"] == "WARNING"


def test_start_monitoring_calls_checks_and_sleeps(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    calls = []
    monkeypatch.setattr(core, "run_checks", lambda config: calls.append(1))
    monkeypatch.setattr(core.time, "sleep", stop_sleep)

    with pytest.raises(KeyboardInterrupt):
        core.start_monitoring(config)

    assert calls == [1]


def test_start_monitoring_survives_error(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    calls = []

    def broken_check(config):
        calls.append(1)
        raise RuntimeError("ошибка")

    monkeypatch.setattr(core, "run_checks", broken_check)
    monkeypatch.setattr(core.time, "sleep", stop_sleep)

    with pytest.raises(KeyboardInterrupt):
        core.start_monitoring(config)

    assert calls == [1]
