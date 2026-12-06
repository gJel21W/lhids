# ==========================================
# 1. Подключение библиотек
# ==========================================

import re
import json
import os
from urllib.parse import unquote


# ==========================================
# 2. Регулярные выражения для поиска атак
# ==========================================

ATTACK_PATTERNS = {
    "sqli": re.compile(
        r"\bunion\s+(?:all\s+)?select\b|"
        r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
        r"\bdrop\s+table\b",
        re.IGNORECASE
    ),

    "xss": re.compile(
        r"<\s*script\b|javascript\s*:|"
        r"\bonerror\s*=|\bonload\s*=",
        re.IGNORECASE
    ),

    "path_traversal": re.compile(
        r"\.\.[/\\]"
    ),

    "command_injection": re.compile(
        r"(?:;|\|\||&&|\|)\s*"
        r"(?:whoami|ls|cat|pwd|bash|sh|id)\b",
        re.IGNORECASE
    )
}


# ==========================================
# 3. Загрузка сохраненных позиций
# ==========================================

def load_offsets(offset_path: str) -> dict:
    """Загружает позиции чтения логов в байтах."""

    try:
        with open(offset_path, "r", encoding="utf-8") as file:
            offsets = json.load(file)

    except FileNotFoundError:
        offsets = {}

    return offsets


# ==========================================
# 4. Анализ отдельной строки
# ==========================================

def analyze_line(line: str) -> str | None:
    """Возвращает тип обнаруженной атаки или None."""

    line = unquote(line)

    for attack_type, pattern in ATTACK_PATTERNS.items():
        if pattern.search(line):
            return attack_type

    return None


# ==========================================
# 5. Основная функция анализа логов
# ==========================================

def check_logs(logs: list[str], offset_path: str) -> list[dict]:
    """Анализирует новые строки логов и сохраняет offsets."""

    offsets = load_offsets(offset_path)
    matches = []

    for log_path in logs:

        if not os.path.isfile(log_path):
            continue

        offset = offsets.get(log_path, 0)
        file_size = os.path.getsize(log_path)

        # Проверяем, не был ли очищен файл
        if offset > file_size:
            offset = 0

        with open(log_path, "rb") as file:

            # Определяем номер последней прочитанной строки
            line_number = file.read(offset).count(b"\n")

            # Переходим к новым данным
            file.seek(offset)

            while True:

                line_offset = file.tell()
                raw_line = file.readline()

                if not raw_line:
                    break

                # Пропускаем незавершенную строку
                if not raw_line.endswith(b"\n"):
                    file.seek(line_offset)
                    break

                line_number += 1

                line = raw_line.decode(
                    "utf-8", errors="replace"
                ).rstrip("\r\n")

                attack_type = analyze_line(line)

                # Сохраняем обнаруженное совпадение
                if attack_type is not None:
                    matches.append({
                        "log_path": log_path,
                        "line_number": line_number,
                        "attack_type": attack_type,
                        "raw_line": line
                    })

            offsets[log_path] = file.tell()

    # Создаем директорию для хранения offsets
    directory = os.path.dirname(offset_path)

    if directory:
        os.makedirs(directory, exist_ok=True)

    # Сохраняем позиции чтения
    with open(offset_path, "w", encoding="utf-8") as file:
        json.dump(offsets, file, indent=4, ensure_ascii=False)

    return matches