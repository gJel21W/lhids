from typing import Optional
import json
import logging
import os
import re
import tempfile
from urllib.parse import unquote


logger = logging.getLogger(__name__)

ATTACK_PATTERNS = {
    "sqli": re.compile(
        r"\bunion\s+(?:all\s+)?select\b|"
        r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
        r"\bdrop\s+table\b",
        re.IGNORECASE,
    ),
    "xss": re.compile(
        r"<\s*script\b|javascript\s*:|"
        r"\bonerror\s*=|\bonload\s*=",
        re.IGNORECASE,
    ),
    "path_traversal": re.compile(r"\.\.[/\\]"),
    "command_injection": re.compile(
        r"(?:;|\|\||&&|\|)\s*"
        r"(?:whoami|ls|cat|pwd|bash|sh|id)\b",
        re.IGNORECASE,
    ),
}


def _validate_offsets(data: object) -> dict:
    """Проверяет структуру загруженных позиций.

    Args:
        data (object): Данные, загруженные из JSON.

    Returns:
        dict: Словарь корректных путей и неотрицательных позиций.
    """
    if not isinstance(data, dict):
        logger.warning("Файл offsets должен содержать JSON-объект")
        return {}

    offsets = {}
    for path, offset in data.items():
        if isinstance(path, str) and type(offset) is int and offset >= 0:
            offsets[path] = offset
        else:
            logger.warning("Некорректная позиция для %r: %r", path, offset)

    return offsets


def load_offsets(offset_path: str) -> dict:
    """Загружает позиции чтения логов в байтах.

    Args:
        offset_path (str): Путь к JSON-файлу с сохраненными позициями.

    Returns:
        dict: Словарь, где ключ — путь к логу, а значение — позиция
            в байтах. При отсутствии или невозможности чтения файла
            возвращает пустой словарь.
    """
    try:
        with open(offset_path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, UnicodeError) as error:
        logger.warning("Поврежден файл offsets %s: %s", offset_path, error)
        return {}
    except PermissionError as error:
        logger.error("Нет прав на чтение %s: %s", offset_path, error)
        return {}
    except OSError as error:
        logger.error("Ошибка чтения %s: %s", offset_path, error)
        return {}

    return _validate_offsets(data)


def save_offsets(offsets: dict, offset_path: str) -> bool:
    """Сохраняет позиции чтения в JSON-файл.

    Сначала записывает временный файл, затем атомарно заменяет старый.

    Args:
        offsets (dict): Словарь путей к логам и позиций в байтах.
        offset_path (str): Путь к JSON-файлу для сохранения.

    Returns:
        bool: True при успешной записи, False при ошибке.
    """
    directory = os.path.dirname(os.path.abspath(offset_path))
    temp_path = None

    try:
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory, delete=False
        ) as file:
            temp_path = file.name
            json.dump(offsets, file, indent=4, ensure_ascii=False)

        os.replace(temp_path, offset_path)
        return True
    except PermissionError as error:
        logger.error("Нет прав на запись %s: %s", offset_path, error)
    except (OSError, TypeError, ValueError) as error:
        logger.error("Ошибка сохранения %s: %s", offset_path, error)
    finally:
        if temp_path is not None:
            try:
                os.remove(temp_path)
            except FileNotFoundError:
                pass
            except OSError as error:
                logger.warning("Не удалось удалить %s: %s", temp_path, error)

    return False


def analyze_line(line: str) -> Optional[str]:
    """Ищет в строке признаки известных типов атак.

    Args:
        line (str): Одна строка из файла лога.

    Returns:
        str | None: Тип первого совпадения или None, если сигнатуры
            не обнаружены.
    """
    decoded_line = unquote(line)

    for attack_type, pattern in ATTACK_PATTERNS.items():
        if pattern.search(decoded_line):
            return attack_type

    return None


def _count_previous_lines(file, offset: int) -> int:
    """Подсчитывает строки до сохраненной байтовой позиции блоками.

    Args:
        file (BinaryIO): Открытый бинарный файл в начале лога.
        offset (int): Число байтов, подлежащих подсчету.

    Returns:
        int: Количество символов перевода строки до offset.

    Raises:
        OSError: Если файл уменьшился во время подсчета.
    """
    remaining = offset
    line_number = 0

    while remaining > 0:
        chunk = file.read(min(remaining, 65536))
        if not chunk:
            raise OSError("Лог уменьшился во время чтения")
        line_number += chunk.count(b"\n")
        remaining -= len(chunk)

    return line_number


def process_log_file(log_path: str, offset: int) -> tuple[list[dict], int]:
    """Анализирует новые завершенные строки одного файла лога.

    Args:
        log_path (str): Путь к файлу лога.
        offset (int): Последняя сохраненная позиция в байтах.

    Returns:
        tuple[list[dict], int]: Список совпадений и новая позиция.
            При ошибке чтения возвращает уже обработанные совпадения
            и позицию после последней полностью обработанной строки.
    """
    matches = []
    new_offset = offset

    try:
        with open(log_path, "rb") as file:
            file_size = os.fstat(file.fileno()).st_size
            if offset < 0 or offset > file_size:
                offset = 0
                new_offset = 0

            line_number = _count_previous_lines(file, offset)
            file.seek(offset)

            while True:
                raw_line = file.readline()
                if not raw_line or not raw_line.endswith(b"\n"):
                    break

                line_number += 1
                line = (
                    raw_line.decode("utf-8", errors="replace")
                    .rstrip("\r\n")
                )
                attack_type = analyze_line(line)

                if attack_type is not None:
                    matches.append({
                        "log_path": log_path,
                        "line_number": line_number,
                        "attack_type": attack_type,
                        "raw_line": line,
                    })

                new_offset = file.tell()

    except FileNotFoundError:
        logger.warning("Лог не найден: %s", log_path)
    except PermissionError as error:
        logger.error("Нет прав на чтение %s: %s", log_path, error)
    except OSError as error:
        logger.error("Ошибка чтения лога %s: %s", log_path, error)

    return matches, new_offset


def check_logs(logs: list[str], offset_path: str) -> list[dict]:
    """Проверяет новые строки логов и сохраняет позиции чтения.

    Args:
        logs (list[str]): Список путей к проверяемым файлам логов.
        offset_path (str): Путь к JSON-файлу с сохраненными позициями.

    Returns:
        list[dict]: Совпадения с ключами log_path, line_number,
            attack_type и raw_line. Если совпадений нет, пустой список.
    """
    offsets = load_offsets(offset_path)
    matches = []

    for log_path in logs:
        if not os.path.isfile(log_path):
            logger.warning("Файл лога недоступен: %s", log_path)
            continue

        offset = offsets.get(log_path, 0)
        file_matches, new_offset = process_log_file(log_path, offset)
        matches.extend(file_matches)
        offsets[log_path] = new_offset

    if not save_offsets(offsets, offset_path):
        logger.warning("При следующем запуске возможен повторный анализ")

    return matches
