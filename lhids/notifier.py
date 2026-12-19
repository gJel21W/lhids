import requests

import time


def validate_event(event):
    """
    Проверяет корректность события безопасности.

    Args:
        event (dict): Данные события безопасности.

    Returns:
        bool: True, если событие корректно, иначе False.
    """
    if not isinstance(event, dict):
        return False

    required_fields = [
        "timestamp", "source", "event_type",
        "severity", "description"
    ]

    for field in required_fields:
        if field not in event:
            return False

        if not isinstance(event[field], str) or not event[field].strip():
            return False

    if event["severity"].strip().upper() not in [
        "WARNING", "CRITICAL"
    ]:
        return False

    if "path" in event:
        if not isinstance(event["path"], str) or not event["path"].strip():
            return False

    line_number = event.get("line_number")

    if line_number is not None:
        if not isinstance(line_number, int) or isinstance(line_number, bool):
            return False

        if line_number < 1:
            return False

    return True


def get_severity_level(severity):
    """
    Преобразует уровень критичности в русское название.

    Args:
        severity (str): Уровень критичности события.

    Returns:
        str: Название уровня на русском языке.

    Raises:
        ValueError: Если уровень критичности неизвестен.
    """
    levels = {
        "WARNING": "Предупреждение",
        "CRITICAL": "Критический"
    }

    if not isinstance(severity, str):
        raise ValueError("Некорректный уровень критичности")

    severity = severity.strip().upper()

    if severity not in levels:
        raise ValueError("Неизвестный уровень критичности")

    return levels[severity]


def format_event(event):
    """
    Форматирует событие безопасности для отправки пользователю.

    Args:
        event (dict): Данные события безопасности.

    Returns:
        str: Отформатированный текст уведомления.

    Raises:
        ValueError: Если данные события некорректны.
    """
    if not validate_event(event):
        raise ValueError("Некорректные данные события")

    severity = get_severity_level(event["severity"])

    message_text = (
        "Предупреждение безопасности\n"
        f"Время: {event['timestamp']}\n"
        f"Источник: {event['source']}\n"
        f"Тип события: {event['event_type']}\n"
        f"Уровень критичности: {severity}\n"
        f"Описание: {event['description']}"
    )

    if "path" in event:
        message_text += f"\nПуть: {event['path']}"

    line_number = event.get("line_number")

    if line_number is not None:
        message_text += f"\nНомер строки: {line_number}"

    return message_text


def validate_telegram_config(bot_token, chat_id):
    """
    Проверяет настройки Telegram.

    Args:
        bot_token (str): Токен Telegram-бота.
        chat_id (str): Идентификатор чата.

    Returns:
        bool: True, если настройки корректны, иначе False.
    """
    if not isinstance(bot_token, str) or not bot_token.strip():
        return False

    if isinstance(chat_id, bool):
        return False

    if not isinstance(chat_id, (str, int)):
        return False

    if isinstance(chat_id, str) and not chat_id.strip():
        return False

    return True


def send_telegram(message_text, bot_token, chat_id):
    """
    Отправляет уведомление в Telegram с повторными попытками.

    Args:
        message_text (str): Текст уведомления.
        bot_token (str): Токен Telegram-бота.
        chat_id (str): Идентификатор чата.

    Returns:
        bool: True при успешной отправке, иначе False.
    """
    if not isinstance(message_text, str) or not message_text.strip():
        return False

    if not validate_telegram_config(bot_token, chat_id):
        return False

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    for attempt in range(3):
        try:
            response = requests.post(
                url,
                data={"chat_id": chat_id, "text": message_text},
                timeout=10
            )
            response.raise_for_status()

            data = response.json()

            if isinstance(data, dict) and data.get("ok") is True:
                return True

        except (requests.RequestException, ValueError):
            pass

        if attempt < 2:
            time.sleep(1)

    return False


def notify(event, notifier_config):
    """
    Форматирует событие и отправляет уведомление выбранным способом.

    Args:
        event (dict): Словарь с данными события.
        notifier_config (dict): Настройки системы уведомлений.

    Returns:
        bool: True при успешной отправке, иначе False.
    """
    if not isinstance(notifier_config, dict):
        return False

    backend = notifier_config.get("backend")

    try:
        message_text = format_event(event)
    except ValueError:
        return False

    if backend == "console":
        try:
            print(message_text)
            return True
        except OSError:
            return False

    if backend == "telegram":
        bot_token = notifier_config.get("bot_token")
        chat_id = notifier_config.get("chat_id")

        return send_telegram(message_text, bot_token, chat_id)

    return False
