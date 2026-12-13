import pytest
from unittest.mock import Mock, patch
from requests.exceptions import RequestException

from lhids.notifier import (
    validate_event, get_severity_level, format_event,
    validate_telegram_config, send_telegram, notify
)


def valid_event():
    return {
        "timestamp": "2026-12-13T22:46:00",
        "source": "fim",
        "event_type": "file_modified",
        "severity": "WARNING",
        "path": "/etc/nginx/nginx.conf",
        "line_number": None,
        "description": "Обнаружено изменение файла"
    }


# 1. validate_event
def test_validate_event_success():
    assert validate_event(valid_event()) is True


def test_validate_event_with_line_number():
    event = valid_event()
    event["line_number"] = 42
    assert validate_event(event) is True


def test_validate_event_failure():
    event = valid_event()
    cases = [
        None,
        "event",
        {},
        {"source": "fim"},
        {**event, "timestamp": ""},
        {**event, "event_type": 123},
        {**event, "description": ""},
        {**event, "severity": "HIGH"},
        {**event, "path": ""},
        {**event, "line_number": 0},
        {**event, "line_number": -1},
        {**event, "line_number": True},
        {**event, "line_number": "42"}
    ]

    for item in cases:
        assert validate_event(item) is False


# 2. get_severity_level
def test_get_severity_level_success():
    cases = {
        "WARNING": "Предупреждение",
        "CRITICAL": "Критический",
        "warning": "Предупреждение",
        "critical": "Критический"
    }

    for value, expected in cases.items():
        assert get_severity_level(value) == expected


def test_get_severity_level_failure():
    for value in ["LOW", "MEDIUM", "HIGH", "UNKNOWN", "", None, 123]:
        with pytest.raises(ValueError):
            get_severity_level(value)


# 3. format_event
def test_format_event_success():
    result = format_event(valid_event())

    for value in [
        "fim",
        "file_modified",
        "Предупреждение",
        "Обнаружено изменение файла"
    ]:
        assert value in result

    assert "Номер строки" not in result


def test_format_event_with_line_number():
    event = valid_event()
    event["line_number"] = 42

    result = format_event(event)

    assert "Номер строки: 42" in result


def test_format_event_failure():
    with pytest.raises(ValueError):
        format_event({})


# 4. validate_telegram_config
def test_validate_telegram_config_success():
    assert validate_telegram_config("123:ABC", "456789") is True
    assert validate_telegram_config("123:ABC", 456789) is True


def test_validate_telegram_config_failure():
    for token, chat in [
        ("", "456789"),
        (None, "456789"),
        ("123:ABC", ""),
        ("123:ABC", None),
        ("123:ABC", 2.5),
        ("123:ABC", True)
    ]:
        assert validate_telegram_config(token, chat) is False


# 5. send_telegram
def test_send_telegram_success():
    response = Mock()
    response.json.return_value = {"ok": True}

    with patch(
        "lhids.notifier.requests.post",
        return_value=response
    ) as post, patch("lhids.notifier.time.sleep"):
        assert send_telegram("Test", "123:ABC", "456789") is True
        post.assert_called_once()


def test_send_telegram_retry_success():
    response = Mock()
    response.json.return_value = {"ok": True}

    with patch(
        "lhids.notifier.requests.post",
        side_effect=[RequestException(), RequestException(), response]
    ) as post, patch("lhids.notifier.time.sleep"):
        assert send_telegram("Test", "123:ABC", "456789") is True
        assert post.call_count == 3


def test_send_telegram_failure():
    with patch("lhids.notifier.requests.post") as post, \
            patch("lhids.notifier.time.sleep"):
        assert send_telegram("", "123:ABC", "456789") is False
        assert send_telegram("Test", "", "456789") is False

        post.side_effect = RequestException()
        assert send_telegram("Test", "123:ABC", "456789") is False
        assert post.call_count == 3

        post.reset_mock()
        response = Mock()
        response.json.return_value = {"ok": False}
        post.return_value = response

        assert send_telegram("Test", "123:ABC", "456789") is False
        assert post.call_count == 3


def test_send_telegram_invalid_response():
    response = Mock()
    response.json.return_value = ["unexpected"]

    with patch(
        "lhids.notifier.requests.post",
        return_value=response
    ) as post, patch("lhids.notifier.time.sleep"):
        assert send_telegram("Test", "123:ABC", "456789") is False
        assert post.call_count == 3


# 6. notify
def test_notify_console_success(capsys):
    assert notify(valid_event(), {"backend": "console"}) is True
    assert "file_modified" in capsys.readouterr().out


def test_notify_console_failure():
    with patch("builtins.print", side_effect=OSError):
        assert notify(valid_event(), {"backend": "console"}) is False


def test_notify_telegram_success():
    config = {
        "backend": "telegram",
        "bot_token": "123:ABC",
        "chat_id": "456789"
    }

    with patch(
        "lhids.notifier.send_telegram",
        return_value=True
    ) as send:
        assert notify(valid_event(), config) is True
        send.assert_called_once()


def test_notify_failure():
    assert notify(valid_event(), {"backend": "unknown"}) is False
    assert notify(valid_event(), None) is False
    assert notify({}, {"backend": "console"}) is False

    config = {
        "backend": "telegram",
        "bot_token": "",
        "chat_id": ""
    }

    assert notify(valid_event(), config) is False

    with patch("lhids.notifier.send_telegram", return_value=False):
        config.update({
            "bot_token": "123:ABC",
            "chat_id": "456789"
        })
        assert notify(valid_event(), config) is False