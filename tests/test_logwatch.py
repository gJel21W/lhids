import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lhids.logwatch import (
    analyze_line,
    check_logs,
    load_offsets,
    process_log_file,
    save_offsets,
)


class TestLogwatch(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.offset_path = str(self.root / "offsets.json")

    def test_load_offsets_valid_json(self):
        expected = {"access.log": 42}
        Path(self.offset_path).write_text(
            json.dumps(expected), encoding="utf-8"
        )
        self.assertEqual(load_offsets(self.offset_path), expected)

    def test_load_offsets_missing(self):
        self.assertEqual(load_offsets(self.offset_path), {})

    def test_load_offsets_invalid_json(self):
        Path(self.offset_path).write_text(
            "{broken", encoding="utf-8"
        )
        self.assertEqual(load_offsets(self.offset_path), {})

    def test_load_offsets_permission_error(self):
        with patch("builtins.open", side_effect=PermissionError("denied")):
            self.assertEqual(load_offsets(self.offset_path), {})

    def test_load_offsets_invalid_values(self):
        data = {
            "ok.log": 10,
            "bad.log": -1,
            "bool.log": True,
            "str.log": "2",
        }
        Path(self.offset_path).write_text(
            json.dumps(data), encoding="utf-8"
        )
        self.assertEqual(
            load_offsets(self.offset_path), {"ok.log": 10}
        )

    def test_analyze_line_sqli(self):
        self.assertEqual(
            analyze_line("GET /search?q=UNION SELECT name"),
            "sqli",
        )

    def test_analyze_line_normal(self):
        self.assertIsNone(analyze_line("GET /index.html HTTP/1.1"))

    def test_analyze_line_other_signatures(self):
        cases = [
            ("GET /?q=%3Cscript%3E", "xss"),
            ("GET /%2E%2E%2Fexample", "path_traversal"),
            ("GET /?q=test; whoami", "command_injection"),
        ]

        for line, attack_type in cases:
            with self.subTest(line=line):
                self.assertEqual(analyze_line(line), attack_type)

    def test_save_offsets_success(self):
        path = str(self.root / "state" / "offsets.json")
        expected = {"access.log": 42}

        self.assertTrue(save_offsets(expected, path))
        self.assertEqual(
            json.loads(Path(path).read_text(encoding="utf-8")),
            expected,
        )

    def test_save_offsets_permission_error(self):
        self.assertTrue(
            save_offsets({"old.log": 10}, self.offset_path)
        )

        with patch(
            "lhids.logwatch.os.replace",
            side_effect=PermissionError("denied"),
        ):
            self.assertFalse(
                save_offsets({"new.log": 20}, self.offset_path)
            )

        self.assertEqual(
            load_offsets(self.offset_path), {"old.log": 10}
        )
        self.assertEqual(
            list(self.root.iterdir()), [Path(self.offset_path)]
        )

    def test_process_log_file_match(self):
        log = self.root / "access.log"
        previous = "GET /привет\n".encode("utf-8")
        new = b"GET /?q=UNION SELECT name\n"
        log.write_bytes(previous + new)

        matches, offset = process_log_file(str(log), len(previous))

        self.assertEqual(
            matches,
            [{
                "log_path": str(log),
                "line_number": 2,
                "attack_type": "sqli",
                "raw_line": new.decode().rstrip("\n"),
            }],
        )
        self.assertEqual(offset, len(previous + new))

    def test_process_log_file_no_match(self):
        log = self.root / "access.log"
        data = b"GET /index.html\n"
        log.write_bytes(data)

        self.assertEqual(
            process_log_file(str(log), 0), ([], len(data))
        )

    def test_process_log_file_permission_error(self):
        with patch("builtins.open", side_effect=PermissionError("denied")):
            self.assertEqual(
                process_log_file("access.log", 12), ([], 12)
            )

    def test_check_logs_incremental(self):
        log = self.root / "access.log"
        log.write_bytes(b"GET /home\nGET /?q=UNION SELECT name\n")

        matches = check_logs([str(log)], self.offset_path)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["line_number"], 2)
        self.assertEqual(check_logs([str(log)], self.offset_path), [])

        with log.open("ab") as file:
            file.write(b"GET /../example\n")

        matches = check_logs([str(log)], self.offset_path)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["line_number"], 3)
        self.assertEqual(matches[0]["attack_type"], "path_traversal")

    def test_check_logs_normal(self):
        log = self.root / "access.log"
        log.write_bytes(b"GET /home\n")

        self.assertEqual(check_logs([str(log)], self.offset_path), [])
        self.assertEqual(
            load_offsets(self.offset_path)[str(log)],
            log.stat().st_size,
        )

    def test_check_logs_incomplete_line(self):
        log = self.root / "access.log"
        prefix = b"GET /home\n"
        log.write_bytes(prefix + b"GET /../example")

        self.assertEqual(check_logs([str(log)], self.offset_path), [])
        self.assertEqual(
            load_offsets(self.offset_path)[str(log)],
            len(prefix),
        )

        with log.open("ab") as file:
            file.write(b"\n")

        matches = check_logs([str(log)], self.offset_path)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["line_number"], 2)

    def test_check_logs_truncated(self):
        log = self.root / "access.log"
        log.write_bytes(b"GET /normal-page\n" * 10)

        check_logs([str(log)], self.offset_path)
        log.write_bytes(b"GET /../example\n")

        matches = check_logs([str(log)], self.offset_path)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["line_number"], 1)


if __name__ == "__main__":
    unittest.main()
