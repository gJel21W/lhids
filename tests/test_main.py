import json
import logging
import sys

import pytest

import main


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


def test_build_parser_reads_config():
    args = main.build_parser().parse_args(["--config", "config.json"])
    assert args.config == "config.json"
    assert args.once is False
    assert args.log_level == "INFO"


def test_build_parser_requires_config():
    with pytest.raises(SystemExit):
        main.build_parser().parse_args([])


def test_setup_logging_sets_level():
    old_level = logging.getLogger().level
    main.setup_logging("DEBUG")
    assert logging.getLogger().level == logging.DEBUG
    logging.getLogger().setLevel(old_level)


def test_setup_logging_bad_level():
    with pytest.raises(ValueError):
        main.setup_logging("VERBOSE")


def test_main_once(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    config_path = save_config(tmp_path, config)
    called = []

    monkeypatch.setattr(main, "build_baseline", lambda files, path: {})
    monkeypatch.setattr(
        main.core, "run_checks", lambda config: called.append(config)
    )
    monkeypatch.setattr(
        sys, "argv", ["main.py", "--config", config_path, "--once"]
    )

    assert main.main() == 0
    assert len(called) == 1


def test_main_starts_monitoring(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    config_path = save_config(tmp_path, config)
    called = []

    def fake_start_monitoring(config):
        called.append(config)
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "build_baseline", lambda files, path: {})
    monkeypatch.setattr(
        main.core, "start_monitoring", fake_start_monitoring
    )
    monkeypatch.setattr(
        sys, "argv", ["main.py", "--config", config_path]
    )

    assert main.main() == 0
    assert len(called) == 1


def test_main_bad_config(tmp_path, monkeypatch):
    missing_path = str(tmp_path / "no-such.json")
    monkeypatch.setattr(
        sys, "argv", ["main.py", "--config", missing_path, "--once"]
    )

    assert main.main() == 1
