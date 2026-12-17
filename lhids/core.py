import json
import logging
import os
import time
from datetime import datetime

from lhids.fim import check_integrity
from lhids.logwatch import check_logs
from lhids.notifier import notify

logger = logging.getLogger(__name__)

REQUIRED_KEYS = [
    "files",
    "logs",
    "interval_seconds",
    "state_dir",
    "baseline_file",
    "offset_file",
    "notifier",
    "telegram",
]

CHANGE_TYPES = {
    "modified": ("file_modified", "WARNING"),
    "deleted": ("file_deleted", "CRITICAL"),
    "created": ("file_created", "WARNING"),
}

ATTACK_LEVELS = {
    "sqli": "CRITICAL",
    "path_traversal": "CRITICAL",
    "xss": "CRITICAL",
    "command_injection": "CRITICAL",
}

DEFAULT_SEVERITY = "WARNING"


def load_config(config_path):
    """Загружает JSON-конфиг и проверяет обязательные ключи.

    Args:
        config_path (str): Путь к файлу конфигурации.

    Returns:
        dict: Словарь с настройками.

    Raises:
        FileNotFoundError: Файл конфигурации не найден.
        PermissionError: Нет прав на чтение файла.
        ValueError: JSON повреждён или отсутствуют нужные ключи.
    """
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)
    except FileNotFoundError:
        raise FileNotFoundError("Не найден файл конфига: " + config_path)
    except PermissionError:
        raise PermissionError("Нет прав на чтение: " + config_path)
    except json.JSONDecodeError:
        raise ValueError("Файл не является JSON: " + config_path)

    if not isinstance(config, dict):
        raise ValueError("Конфиг должен быть словарём")

    for key in REQUIRED_KEYS:
        if key not in config:
            raise ValueError("В конфиге нет ключа: " + key)

    if not isinstance(config["files"], list):
        raise ValueError("files должен быть списком")
    if not isinstance(config["logs"], list):
        raise ValueError("logs должен быть списком")

    for key in ("state_dir", "baseline_file", "offset_file"):
        if not isinstance(config[key], str) or not config[key].strip():
            raise ValueError(key + " должен быть непустой строкой")

    interval = config["interval_seconds"]
    if (not isinstance(interval, int) or isinstance(interval, bool)
            or interval <= 0):
        raise ValueError("interval_seconds должен быть больше нуля")

    if not isinstance(config["notifier"], dict):
        raise ValueError("notifier должен быть словарём")

    backend = config["notifier"].get("backend")
    if backend not in ("console", "telegram"):
        raise ValueError("Неизвестный backend: " + str(backend))

    if not isinstance(config["telegram"], dict):
        raise ValueError("telegram должен быть словарём")

    if backend == "telegram":
        if not config["telegram"].get("bot_token"):
            raise ValueError("Для telegram нужен bot_token")
        if not config["telegram"].get("chat_id"):
            raise ValueError("Для telegram нужен chat_id")

    return config


def make_event(source, event_type, severity, path, description,
               line_number=None):
    """Создаёт событие безопасности.

    Args:
        source (str): Источник события, "fim" или "log".
        event_type (str): Тип события.
        severity (str): Уровень важности, "WARNING" или "CRITICAL".
        path (str): Путь к файлу или логу.
        description (str): Описание события.
        line_number (int | None): Номер строки или None.

    Returns:
        dict: Словарь event из семи ключей.

    Raises:
        ValueError: Если source или severity неизвестны.
    """
    if source not in ("fim", "log"):
        raise ValueError("source должен быть fim или log")
    if severity not in ("WARNING", "CRITICAL"):
        raise ValueError("severity должен быть WARNING или CRITICAL")
    if line_number is not None and not isinstance(line_number, int):
        raise ValueError("line_number должен быть числом или None")

    timestamp = datetime.now().isoformat(timespec="seconds")

    return {
        "timestamp": timestamp,
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "path": path,
        "line_number": line_number,
        "description": description,
    }


def build_notifier_config(config):
    """Готовит настройки уведомлений для модуля notifier.

    Args:
        config (dict): Общий словарь конфигурации.

    Returns:
        dict: Настройки для notify: backend и (при telegram) токен и чат.
    """
    notifier_config = {
        "backend": config["notifier"]["backend"],
    }

    if config["notifier"]["backend"] == "telegram":
        telegram = config["telegram"]
        notifier_config["bot_token"] = telegram["bot_token"]
        notifier_config["chat_id"] = telegram["chat_id"]

    return notifier_config


def send_event(event, notifier_config):
    """Отправляет одно событие и не даёт уведомлению уронить программу.

    Args:
        event (dict): Словарь события.
        notifier_config (dict): Настройки модуля уведомлений.

    Returns:
        bool: True, если уведомление отправлено успешно.
    """
    try:
        result = notify(event, notifier_config)
        return bool(result)
    except Exception as e:
        logger.error("Не удалось отправить уведомление: %s", e)
        return False


def process_fim_changes(changes, notifier_config):
    """Преобразует изменения из FIM в события и отправляет их.

    Args:
        changes (list): Список изменений от check_integrity.
        notifier_config (dict): Настройки уведомлений.

    Returns:
        int: Количество отправленных событий.
    """
    sent = 0

    for change in changes:
        change_type = change.get("change_type")

        if change_type not in CHANGE_TYPES:
            logger.warning("FIM: неизвестный тип изменения: %s", change_type)
            continue

        event_type, severity = CHANGE_TYPES[change_type]
        old_hash = str(change.get("old_hash"))[:12]
        new_hash = str(change.get("new_hash"))[:12]

        description = "Файл %s: %s -> %s" % (change_type, old_hash, new_hash)

        event = make_event(
            "fim",
            event_type,
            severity,
            change["file_path"],
            description,
        )

        if send_event(event, notifier_config):
            sent += 1

    return sent


def process_log_matches(matches, notifier_config):
    """Преобразует совпадения из логов в события и отправляет их.

    Args:
        matches (list): Список совпадений от check_logs.
        notifier_config (dict): Настройки уведомлений.

    Returns:
        int: Количество отправленных событий.
    """
    sent = 0

    for match in matches:
        attack = match.get("attack_type")

        if not isinstance(attack, str) or not attack:
            logger.warning("logwatch: пустой тип атаки: %r", attack)
            continue

        if attack not in ATTACK_LEVELS:
            logger.warning("logwatch: неизвестный тип атаки: %s", attack)

        severity = ATTACK_LEVELS.get(attack, DEFAULT_SEVERITY)

        event = make_event(
            "log",
            attack,
            severity,
            match["log_path"],
            str(match.get("raw_line", "")),
            line_number=match.get("line_number"),
        )

        if send_event(event, notifier_config):
            sent += 1

    return sent


def run_checks(config):
    """Делает один проход проверки файлов и логов.

    Args:
        config (dict): Словарь конфигурации.

    Returns:
        None: Найденные события отправляются через notifier.notify.
    """
    baseline_path = os.path.join(
        config["state_dir"], config["baseline_file"]
    )
    offset_path = os.path.join(
        config["state_dir"], config["offset_file"]
    )
    notifier_config = build_notifier_config(config)

    logger.info("Выполняется проверка файлов и логов")

    try:
        changes = check_integrity(config["files"], baseline_path)
        process_fim_changes(changes, notifier_config)
    except Exception as e:
        logger.error("Ошибка проверки файлов: %s", e)

    try:
        matches = check_logs(config["logs"], offset_path)
        process_log_matches(matches, notifier_config)
    except Exception as e:
        logger.error("Ошибка проверки логов: %s", e)


def start_monitoring(config):
    """Запускает бесконечный цикл проверок с заданным интервалом.

    Args:
        config (dict): Словарь конфигурации.

    Returns:
        None: Работает, пока программу не остановят.
    """
    interval = config["interval_seconds"]
    logger.info("Главный цикл запущен, интервал %d с", interval)

    while True:
        try:
            run_checks(config)
        except Exception as e:
            logger.error("Ошибка в главном цикле: %s", e)

        time.sleep(interval)
