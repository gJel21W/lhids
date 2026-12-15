import hashlib
import json

import pytest

from lhids/fim import build_baseline, calculate_hash, check_integrity


def test_calculate_hash_ok(tmp_path):
    """Положительный тест: проверка расчёта SHA-256 хэша."""
    test_file = tmp_path / "test.txt"
    test_file.write_text("hello", encoding="utf-8")

    expected = hashlib.sha256(b"hello").hexdigest()
    assert calculate_hash(str(test_file)) == expected


def test_calculate_hash_error(tmp_path):
    """Отрицательный тест: ошибка при несуществующем файле и неверном типе."""
    missing = tmp_path / "no_file.txt"
    with pytest.raises(FileNotFoundError):
        calculate_hash(str(missing))

    with pytest.raises(TypeError):
        calculate_hash(123)


def test_build_baseline_ok(tmp_path):
    """Положительный тест: создание эталона и сохранение в JSON."""
    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("111", encoding="utf-8")
    f2.write_text("222", encoding="utf-8")

    baseline = tmp_path / "baseline.json"
    res = build_baseline([str(f1), str(f2)], str(baseline))

    assert baseline.exists()
    assert res[str(f1)] == calculate_hash(str(f1))
    assert res[str(f2)] == calculate_hash(str(f2))


def test_build_baseline_error(tmp_path):
    """Отрицательный тест: ошибка при неверных аргументах."""
    baseline = tmp_path / "baseline.json"
    with pytest.raises(TypeError):
        build_baseline("not_a_list", str(baseline))

    with pytest.raises(ValueError):
        build_baseline([], "")


def test_check_integrity_ok(tmp_path):
    """Положительный тест: поиск изменённых, удалённых и новых файлов."""
    f1 = tmp_path / "f1.txt"
    f2 = tmp_path / "f2.txt"
    f3 = tmp_path / "f3.txt"

    f1.write_text("old", encoding="utf-8")
    f2.write_text("delete_me", encoding="utf-8")

    baseline = tmp_path / "baseline.json"
    build_baseline([str(f1), str(f2)], str(baseline))

    f1.write_text("new", encoding="utf-8")
    f2.unlink()
    f3.write_text("created", encoding="utf-8")

    changes = check_integrity([str(f1), str(f3)], str(baseline))
    assert len(changes) == 3

    types = {}
    for item in changes:
        types[item["file_path"]] = item["change_type"]

    assert types[str(f1)] == "modified"
    assert types[str(f2)] == "deleted"
    assert types[str(f3)] == "created"


def test_check_integrity_error(tmp_path):
    """Отрицательный тест: ошибка если эталон не найден или битый."""
    f1 = tmp_path / "f1.txt"
    f1.write_text("data", encoding="utf-8")

    no_baseline = tmp_path / "missing.json"
    with pytest.raises(FileNotFoundError):
        check_integrity([str(f1)], str(no_baseline))

    bad_baseline = tmp_path / "bad.json"
    bad_baseline.write_text("{broken json", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        check_integrity([str(f1)], str(bad_baseline))
