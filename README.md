# L-HIDS

Легковесная система обнаружения вторжений на уровне хоста (Host-based Intrusion Detection System) для веб-серверов: мониторинг целостности файлов по алгоритму SHA-256, обнаружение атак на основе регулярных выражений в логах Nginx/Apache и оповещения в Telegram. Python, интерфейс командной строки + systemd.

## Содержание

- [Что умеет](#что-умеет)
- [Как устроено](#как-устроено)
- [Требования](#требования)
- [Установка](#установка)
- [Конфиг](#конфиг)
- [Запуск](#запуск)
- [Пример работы](#пример-работы)
- [Telegram](#telegram)
- [systemd](#systemd)
- [Тесты](#тесты)
- [Документация](#документация)
- [Структура проекта](#структура-проекта)
- [Возможные ошибки](#возможные-ошибки)

## Что умеет

- считает SHA-256 для файлов из конфига и хранит эталон в `baseline.json`;
- на каждом проходе ищет изменённые, удалённые и новые файлы;
- читает новые строки логов: позиция хранится в `offsets.json`;
- ищет четыре типа атак: `sqli`, `xss`, `path_traversal`, `command_injection`;
- собирает событие в одном формате и отдаёт его в `console` или `telegram`;
- умеет работать в цикле с интервалом из конфига и запускаться как служба systemd.

## Как устроено

L-HIDS состоит из четырёх модулей и одного CLI:

- `lhids/fim.py` - контроль целостности файлов по SHA-256;
- `lhids/logwatch.py` - чтение новых строк логов и поиск атак по регулярным выражениям;
- `lhids/notifier.py` - форматирование и отправка событий;
- `lhids/core.py` - конфиг, события, главный цикл;
- `main.py` - точка входа.

```
main.py
  ├─ fim.check_integrity ────────┐
  └─ logwatch.check_logs ────────┴─→ core (make_event) → notifier → console / Telegram
```

При первом запуске `main.py` читает конфиг, создаёт `state_dir` и, если эталона ещё нет, собирает его. `baseline.json` - это обычный словарь `{путь: sha256}`. Дальше каждый проход выглядит так:

1. `fim.check_integrity` сравнивает текущие хэши с эталоном и возвращает список изменений.
2. `logwatch.check_logs` дочитывает каждый лог с сохранённого offset и прогоняет новые строки по регуляркам.
3. Ядро превращает изменения и совпадения в события и вызывает `notifier.notify`.

### События

Событие - словарь из семи полей: `timestamp`, `source`, `event_type`, `severity`, `path`, `line_number`, `description`.

| Источник | `event_type` | `severity` |
|---|---|---|
| FIM | `file_modified`, `file_created` | `WARNING` |
| FIM | `file_deleted` | `CRITICAL` |
| Логи | `sqli`, `xss`, `path_traversal`, `command_injection` | `CRITICAL` |

Что именно ищем в логах (`ATTACK_PATTERNS` в `lhids/logwatch.py`):

- SQL-инъекции: `union select`, `or 1=1`, `drop table`;
- XSS: `<script`, `javascript:`, `onerror=`, `onload=`;
- path traversal: `../` и `..\`;
- command injection: `;`, `|`, `||` или `&&`, а после них - `whoami`, `ls`, `cat`, `pwd`, `bash`, `sh` или `id`.

Regex для SQLi, XSS и command injection регистронезависимые. Список лежит в одном словаре, так что новый тип атаки добавляется без переписывания остального кода.

## Требования

- Python 3.10+ и `pip`;
- для работы в режиме службы - Linux с systemd; локально программа запускается и на Windows;
- доступ на чтение к контролируемым файлам и логам;
- права на запись в `state_dir`.

## Установка

```bash
git clone https://github.com/gJel21W/lhids.git
cd lhids

# опционально использование виртуального окружения
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate         # Windows (cmd)
# .venv\Scripts\Activate.ps1     # Windows (PowerShell)

python -m pip install -r requirements.txt
```

В `requirements.txt` три библиотеки: `pytest` для тестов, `requests` для Telegram и `sphinx` для сборки документации.

## Конфиг

JSON-файл, путь к которому передаётся через `--config`. Пример - `config.example`:

```json
{
    "files": ["www/index.php", "www/config.php"],
    "logs": ["logs/access.log", "logs/error.log"],
    "interval_seconds": 10,
    "state_dir": "state",
    "baseline_file": "baseline.json",
    "offset_file": "offsets.json",
    "notifier": {"backend": "console"},
    "telegram": {"bot_token": "", "chat_id": ""}
}
```

| Ключ | Зачем нужен |
|---|---|
| `files` | список файлов, за которыми следит FIM |
| `logs` | список лог-файлов веб-сервера |
| `interval_seconds` | пауза между проходами в режиме цикла, больше нуля |
| `state_dir` | каталог для `baseline.json` и `offsets.json`; создаётся сам |
| `baseline_file` | имя файла эталона внутри `state_dir` |
| `offset_file` | имя файла с позициями чтения логов |
| `notifier.backend` | `console` или `telegram` |
| `telegram.bot_token`, `telegram.chat_id` | доступы к боту; нужны только при `backend: "telegram"` |

Все восемь ключей обязательны, даже если выбран `console`; блок `telegram` можно оставить с пустыми строками.

Относительные пути считаются от каталога, из которого запущена программа (в systemd это `WorkingDirectory`). Для реального использования лучше писать абсолютные: `/var/www/html/index.php`, `/var/log/nginx/access.log`, `state_dir: /var/lib/lhids`.

Если какого-то файла или лога из списка нет, то при сборке baseline и при чтении логов такие пути пропускаются с предупреждением в лог. Файл, который появится позже, будет обнаружен как `file_created`.

## Запуск

```bash
# один проход; при первом запуске эталон соберётся сам
python main.py --config config.example --once

# пересобрать эталон и сделать проход
python main.py --config config.example --once --build-baseline

# работать в цикле с интервалом из конфига
python main.py --config config.example
```

Флаги:

- `--config` - путь к JSON-конфигу, обязательный;
- `--build-baseline` - пересобрать `baseline.json` перед запуском;
- `--once` - сделать один проход и выйти;
- `--log-level` - `DEBUG`, `INFO` или `WARNING`, по умолчанию `INFO`.

В цикле программа спит `interval_seconds` между проходами; остановка - `Ctrl+C`. Полный список флагов - `python main.py --help`.

## Пример работы

Для проверки создаются `www/index.php` и `logs/access.log` (с одной обычной строкой). Файлы `www/config.php` и `logs/error.log` из примера конфига можно не создавать - они пропустятся с предупреждениями. После первого прохода `index.php` меняется, а в лог дописываются четыре строки (это не настоящий nginx-лог, просто строки для демонстрации):

```
127.0.0.1 - - "GET /?id=1 UNION SELECT 1 HTTP/1.1" 200
127.0.0.1 - - "GET /?q=<script>alert(1)</script> HTTP/1.1" 200
127.0.0.1 - - "GET /../../etc/passwd HTTP/1.1" 404
127.0.0.1 - - "GET /?q=test; whoami HTTP/1.1" 200
```

После второго прохода (`python main.py --config config.example --once`) в консоли будет примерно так (служебные строки лога опущены, хэши обрезаны до 12 символов):

```
Предупреждение безопасности
Время: 2026-12-19T03:37:39
Источник: fim
Тип события: file_modified
Уровень критичности: Предупреждение
Описание: Файл modified: b85a0b809eda -> 2d433ea9df94
Путь: /home/fox/server/www/index.php

Предупреждение безопасности
Время: 2026-12-19T03:37:39
Источник: log
Тип события: sqli
Уровень критичности: Критический
Описание: '127.0.0.1 - - "GET /?id=1 UNION SELECT 1 HTTP/1.1" 200'
Путь: /home/fox/server/logs/access.log
Номер строки: 2
```

<img width="828" height="954" alt="image" src="https://github.com/user-attachments/assets/37b84574-6c35-4f69-ba9c-bf1d9a036e39" />


После прохода в `state/` появятся `baseline.json` и `offsets.json`. Если запустить `--once` ещё раз без пересборки эталона, `file_modified` повторится (baseline старый), а события из логов уже не повторятся - offset сдвинут. Чтобы `file_modified` пропал, файл нужно вернуть к прежнему виду или пересобрать baseline.

## Telegram

В конфиге:

```json
"notifier": {"backend": "telegram"},
"telegram": {"bot_token": "123456789:AA...", "chat_id": "123456789"}
```

Токен выдаёт @BotFather, `chat_id` - идентификатор чата с ботом. Отправка идёт через `sendMessage` Telegram Bot API: таймаут 10 секунд, до трёх попыток с паузой в одну секунду.

Если отправить так и не получилось, `notify` вернёт `False`: программа не упадёт, но событие в чат не придёт. В лог при этом ничего не пишется. При `backend: "telegram"` события в консоль уже не печатаются.

<img width="710" height="284" alt="image" src="https://github.com/user-attachments/assets/adb8537f-163d-4ae8-8ab2-6f4681141e67" />


## systemd

Пример unit-файла - `docs/systemd/lhids.service`. Он рассчитан на такую конфигурацию:

- код - `/opt/lhids`;
- конфиг - `/etc/lhids/config.json`;
- состояние - `/var/lib/lhids`;
- пользователь - `lhids`.

Установка (Debian/Ubuntu, через sudo):

```bash
sudo useradd --system --home-dir /opt/lhids --shell /usr/sbin/nologin lhids
sudo git clone https://github.com/gJel21W/lhids.git /opt/lhids
cd /opt/lhids
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
sudo mkdir -p /etc/lhids
sudo cp config.example /etc/lhids/config.json
sudo install -d -o lhids -g lhids /var/lib/lhids
sudo usermod -aG adm lhids
sudo cp docs/systemd/lhids.service /etc/systemd/system/lhids.service
sudo systemctl daemon-reload
sudo systemctl enable --now lhids
```

Проверка:

```bash
systemctl status lhids
journalctl -u lhids -f
```

<img width="1459" height="446" alt="image" src="https://github.com/user-attachments/assets/775ecf23-aaf0-4cbc-8a75-e25b81465776" />


В unit-файле `ExecStart` указывает на `/usr/bin/python3`. Если зависимости ставились в venv, строку нужно поправить на `/opt/lhids/.venv/bin/python /opt/lhids/main.py --config /etc/lhids/config.json`. При ошибке в конфиге процесс завершится с кодом 1, а systemd будет перезапускать его раз в 5 секунд (`Restart=on-failure`, `RestartSec=5`); причина будет видна в `journalctl`.

## Тесты

Из корня проекта:

```bash
pytest -q
```

Сейчас 61 тест: `test_core.py` - 13, `test_main.py` - 7, `test_fim.py` - 6, `test_logwatch.py` - 17, `test_notifier.py` - 18.

## Документация

HTML-документация находится в `docs/html` - открывается `docs/html/index.html` ([ссылка](docs/html/index.html)). Она собирается Sphinx из докстрингов `lhids.fim`, `lhids.logwatch`, `lhids.notifier`, `lhids.core` и `main`.

Исходники - в `docs/source`: `conf.py`, `index.rst`, `lhids.rst`, `modules.rst`, `main.rst`. Файлы `lhids.rst` и `modules.rst` получены командой `sphinx-apidoc -o docs/source lhids`, а `main.rst` написан вручную: `main.py` лежит в корне, а не внутри пакета, и apidoc его не видит.

Пересобрать после правки докстрингов:

```bash
python -m sphinx -d docs/_build/doctrees -b html docs/source docs/html
```

`docs/_build` - служебный кэш doctrees, в репозиторий он не попадает.

<img width="1468" height="1085" alt="image" src="https://github.com/user-attachments/assets/e540e3ea-70ac-4f3d-a2e0-9eda6144b8a2" />

## Структура проекта

```
lhids/
  core.py        - конфиг, события, цикл проверок
  fim.py         - SHA-256, baseline, изменения файлов
  logwatch.py    - offsets, чтение логов, регулярки
  notifier.py    - формат события, console/Telegram
main.py          - CLI
config.example   - пример конфига
requirements.txt - pytest, requests, sphinx
tests/           - тесты (pytest)
docs/source/     - исходники Sphinx
docs/html/       - собранная HTML-документация
docs/systemd/    - пример unit-файла
```

## Возможные ошибки

- **`file_modified` повторяется каждый проход.** Baseline не обновляется сам - либо его пересобирают (`--build-baseline`), либо файл возвращается к прежнему виду.
- **`ValueError: Для telegram нужен bot_token`.** Выбран `backend: "telegram"`, но токен или chat_id пустые - стоит проверить блок `telegram`.
- **Атаки в логе есть, а событий нет.** Стоит убедиться, что путь к логу в конфиге верный и что пользователь, от которого запущена программа, может читать файл.
- **`--once` ничего не вывел.** Если файлы не менялись и атак не было - так и должно быть. Стоит заглянуть в `state/offsets.json` и `baseline.json`.
