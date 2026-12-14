import hashlib
import json
import logging
from pathlib import Path

logger = logging.getLogger("fim")

CHUNK_SIZE = 128 * 1024


def calculate_hash(file_path):
    """Вычисляет SHA-256 хэш файла с чтением по блокам.

    Args:
        file_path (str): Путь к файлу.

    Returns:
        str: SHA-256 хэш файла в шестнадцатеричном формате
            (hex_digest).

    Raises:
        TypeError: Если file_path не является строкой.
        ValueError: Если file_path пустой.
        FileNotFoundError: Если файл не найден.
        IsADirectoryError: Если путь указывает на директорию,
            а не на файл.
        PermissionError: Если нет прав на чтение файла.
        OSError: Если возникла ошибка при чтении файла.
    """
    if not isinstance(file_path, str):
        raise TypeError("file_path must be a string!")
    if file_path.strip() == "":
        raise ValueError("file_path must be not empty!")

    target = Path(file_path)
    if not target.exists():
        raise FileNotFoundError(f"File is not found: {file_path}")
    if not target.is_file():
        raise IsADirectoryError(f"It's a directory, not a file: {file_path}")

    sha256 = hashlib.sha256()
    try:
        with open(target, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha256.update(chunk)
    except PermissionError as err:
        logger.error("No permission to read file %s: %s", file_path, err)
        raise
    except OSError as err:
        logger.error("Error reading file %s: %s", file_path, err)
        raise

    hex_digest = sha256.hexdigest()
    return hex_digest


def build_baseline(files, baseline_path):
    """Считает SHA-256 хэши для списка файлов и сохраняет эталон
    в JSON.

    Args:
        files (list[str]): Список путей к файлам.
        baseline_path (str): Путь к файлу состояния (JSON).

    Returns:
        dict[str, str]: Словарь baseline_data вида
            {"путь_к_файлу": "хэш"}.

    Raises:
        TypeError: Если files не список или baseline_path не строка.
        ValueError: Если baseline_path пустой.
        IsADirectoryError: Если baseline_path указывает на директорию.
        PermissionError: Если нет прав на запись файла эталона.
        OSError: Если не удалось создать директорию или записать
            JSON-файл.
    """
    if not isinstance(files, list):
        raise TypeError("Argument files must be a string")
    if not isinstance(baseline_path, str):
        raise TypeError("Argument baseline_path must be a string")
    if baseline_path.strip() == "":
        raise ValueError("Argument baseline_path must be not empty")

    baseline_file = Path(baseline_path)
    if baseline_file.is_dir():
        raise IsADirectoryError(
            f"Path to ethalon file is a directory: {baseline_path}"
        )

    baseline_data = {}
    skipped = 0

    # Ловим ошибки calculate_hash внутри цикла, чтобы один проблемный
    # файл не обрывал создание эталона для других
    for file_path in files:
        if isinstance(file_path, str) and file_path in baseline_data:
            continue

        try:
            baseline_data[file_path] = calculate_hash(file_path)
        except (TypeError, ValueError) as err:
            logger.warning("Incorrect path %r: %s", file_path, err)
            skipped += 1
        except (FileNotFoundError, IsADirectoryError) as err:
            logger.warning("File not found: %s", err)
            skipped += 1
        except PermissionError:
            logger.warning("No permisson to file: %s", file_path)
            skipped += 1
        except OSError as err:
            logger.warning("Error file reading %s: %s", file_path, err)
            skipped += 1

    if skipped > 0:
        logger.info("Files skipped while creating an ethalon: %d", skipped)

    folder = baseline_file.parent
    try:
        if not folder.exists():
            folder.mkdir(parents=True, exist_ok=True)
        with open(baseline_file, "w", encoding="utf-8") as f:
            json.dump(baseline_data, f, indent=4, ensure_ascii=False)
    except PermissionError as err:
        logger.error("No permisson to read file %s: %s", baseline_path, err)
        raise
    except (TypeError, ValueError) as err:
        logger.error("Error saving ehtalon file in JSON: %s", err)
        raise
    except OSError as err:
        logger.error("Error creating ethalon file %s: %s", baseline_path, err)
        raise

    return baseline_data


def check_integrity(files, baseline_path):
    """Сравнивает текущее состояние файлов с эталонным JSON-файлом.

    Args:
        files (list[str]): Список путей к проверяемым файлам.
        baseline_path (str): Путь к эталонному JSON-файлу.

    Returns:
        list[dict[str, str | None]]: Список словарей changes формата
            {"change_type": "modified" | "deleted" | "created",
             "file_path": "путь", "old_hash": "...",
             "new_hash": "..."}.

    Raises:
        TypeError: Если аргументы или записи в эталоне имеют
            неверный тип.
        ValueError: Если baseline_path пустой или в JSON не словарь.
        FileNotFoundError: Если файл эталона не найден.
        IsADirectoryError: Если baseline_path указывает
            на директорию.
        json.JSONDecodeError: Если JSON-файл повреждён.
        UnicodeDecodeError: Если файл эталона не в кодировке UTF-8.
        PermissionError: Если нет прав на чтение файла эталона.
        OSError: Если файл эталона не удалось прочитать.
    """
    if not isinstance(files, list):
        raise TypeError("Argument files must be a list of paths")
    if not isinstance(baseline_path, str):
        raise TypeError("Argument baseline_path must be a string")
    if baseline_path.strip() == "":
        raise ValueError("Argument baseline_path must be not empty")

    baseline_file = Path(baseline_path)
    if not baseline_file.exists():
        raise FileNotFoundError(f"Ethalon file is not found: {baseline_path}")
    if not baseline_file.is_file():
        raise IsADirectoryError(
            f"Path to ethalon file is a directory: {baseline_path}"
        )

    try:
        with open(baseline_file, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except json.JSONDecodeError as err:
        logger.error(
            "Corrupted JSON in ethalon file %s: %s",
            baseline_path,
            err,
        )
        raise
    except UnicodeDecodeError as err:
        logger.error("UTF-8 error in ethalon file %s: %s", baseline_path, err)
        raise
    except PermissionError as err:
        logger.error(
            "No permisson to read ethalon file %s: %s",
            baseline_path,
            err,
        )
        raise
    except OSError as err:
        logger.error(
            "Error reading ethalon file %s: %s",
            baseline_path,
            err,
        )
        raise

    if not isinstance(raw_data, dict):
        raise ValueError("Ethalon file must contain a JSON-dictionary")

    baseline_data = {}
    for file_path, digest in raw_data.items():
        if not isinstance(file_path, str) or file_path.strip() == "":
            raise TypeError(
                f"Ehtalon file contains incorrect path: {file_path!r}"
            )
        if not isinstance(digest, str) or digest.strip() == "":
            raise TypeError(
                f"Incorrect hash for file {file_path}: {digest!r}"
            )
        baseline_data[file_path] = digest

    changes = []
    seen_files = set()

    # Сохраняем успешно проверенные пути в seen_files,
    # чтобы отсечь дубликаты в files
    for file_path in files:
        if isinstance(file_path, str) and file_path in seen_files:
            continue

        try:
            new_hash = calculate_hash(file_path)
        except (TypeError, ValueError, OSError) as err:
            logger.warning("Skipped %r: %s", file_path, err)
            continue

        seen_files.add(file_path)
        if file_path not in baseline_data:
            changes.append({
                "change_type": "created",
                "file_path": file_path,
                "old_hash": None,
                "new_hash": new_hash,
            })
        elif new_hash != baseline_data[file_path]:
            changes.append({
                "change_type": "modified",
                "file_path": file_path,
                "old_hash": baseline_data[file_path],
                "new_hash": new_hash,
            })

    for file_path, old_hash in baseline_data.items():
        if file_path not in seen_files:
            changes.append({
                "change_type": "deleted",
                "file_path": file_path,
                "old_hash": old_hash,
                "new_hash": None,
            })

    return changes