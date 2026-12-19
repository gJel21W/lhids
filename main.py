"""Запуск проверок из командной строки.

Запуск:
    python main.py --config config.json
    python main.py --config config.json --once

Скрипт читает конфиг, создаёт каталог состояния, при необходимости
собирает baseline и запускает главный цикл или один проход проверки.
"""

import argparse
import logging
import os
import sys

from lhids import core
from lhids.fim import build_baseline

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING")


def build_parser() -> argparse.ArgumentParser:
    """Создаёт парсер аргументов командной строки.

    Returns:
        argparse.ArgumentParser с аргументами --config,
        --build-baseline, --once и --log-level.
    """
    parser = argparse.ArgumentParser(
        description="L-HIDS: контроль целостности файлов и анализ логов",
        epilog="Пример: python main.py --config config.json --once",
    )
    parser.add_argument(
        "--config",
        required=True,
        help="путь к JSON-файлу конфига",
    )
    parser.add_argument(
        "--build-baseline",
        action="store_true",
        help="пересобрать baseline перед запуском",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="сделать один проход и выйти",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=LOG_LEVELS,
        help="уровень логирования",
    )
    return parser


def setup_logging(level: str) -> None:
    """Включает логирование с нужным уровнем.

    Args:
        level: уровень логирования: DEBUG, INFO или WARNING.

    Returns:
        None. Настраивает корневой логгер.
    """
    levels = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
    }
    if level not in levels:
        raise ValueError("Неизвестный уровень: " + level)
    logging.basicConfig(level=levels[level], format=LOG_FORMAT)
    logging.getLogger().setLevel(levels[level])


def _state_paths(config):
    """Возвращает путь к baseline и путь к offset."""
    baseline_path = os.path.join(
        config["state_dir"], config["baseline_file"]
    )
    offset_path = os.path.join(
        config["state_dir"], config["offset_file"]
    )
    return baseline_path, offset_path


def _prepare_state(config: dict, rebuild: bool) -> bool:
    """Создаёт каталог состояния и baseline.

    Args:
        config: словарь с настройками из конфига.
        rebuild: True, если baseline нужно собрать заново.

    Returns:
        True, если всё готово к запуску, иначе False.
    """
    state_dir = config["state_dir"]
    try:
        os.makedirs(state_dir, exist_ok=True)
    except OSError as error:
        logging.error("Не создан каталог %s: %s", state_dir, error)
        return False

    baseline_path, _ = _state_paths(config)
    if not rebuild and os.path.exists(baseline_path):
        logging.info("Baseline уже есть: %s", baseline_path)
        return True

    logging.info(
        "Собираю baseline по %d файл(ам): %s",
        len(config["files"]),
        baseline_path,
    )
    try:
        build_baseline(config["files"], baseline_path)
    except Exception as error:
        logging.error("Baseline не собран: %s", error)
        return False
    return True


def _log_start(config, args):
    """Пишет в лог параметры запуска."""
    baseline_path, offset_path = _state_paths(config)
    logging.info(
        "L-HIDS старт: файлов %d, логов %d, интервал %d с",
        len(config["files"]),
        len(config["logs"]),
        config["interval_seconds"],
    )
    logging.info("Baseline: %s", baseline_path)
    logging.info("Offsets: %s", offset_path)
    logging.info("Режим: %s", "один проход" if args.once else "цикл")


def main() -> int:
    """Запускает L-HIDS по аргументам командной строки.

    Returns:
        Код возврата: 0 при успехе, 1 при ошибке конфига или запуска.
    """
    args = build_parser().parse_args()
    setup_logging(args.log_level)

    try:
        config = core.load_config(args.config)
    except (OSError, ValueError) as error:
        logging.error("Ошибка конфига: %s", error)
        return 1

    if not _prepare_state(config, args.build_baseline):
        return 1

    _log_start(config, args)

    if args.once:
        try:
            core.run_checks(config)
        except Exception as error:
            logging.error("Проход завершился ошибкой: %s", error)
            return 1
        logging.info("Проход закончен")
        return 0

    try:
        core.start_monitoring(config)
    except KeyboardInterrupt:
        logging.info("Остановка по Ctrl+C")
    return 0


if __name__ == "__main__":
    sys.exit(main())
