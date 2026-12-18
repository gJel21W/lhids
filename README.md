# L-HIDS

Легковесная система обнаружения вторжений на уровне хоста (Host-based Intrusion Detection System) для веб-серверов: мониторинг целостности файлов по алгоритму SHA-256, обнаружение атак на основе регулярных выражений в логах Nginx/Apache и оповещения в Telegram. Python, интерфейс командной строки + systemd.

## Содержание

- [Что умеет](#что-умеет)
- [Как устроено](#как-устроено)
- [Требования](#требования)
- [Установка](#установка)
- [Конфиг](#конфиг)
- [Запуск](#запуск)
- [Telegram](#telegram)
- [systemd](#systemd)
- [Документация](#документация)
- [Структура проекта](#структура-проекта)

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

- Python 3.10+;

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

## Telegram

В конфиге:

```json
"notifier": {"backend": "telegram"},
"telegram": {"bot_token": "123456789:AA...", "chat_id": "123456789"}
```

Токен выдаёт @BotFather, `chat_id` - идентификатор чата с ботом. Отправка идёт через `sendMessage` Telegram Bot API: таймаут 10 секунд, до трёх попыток с паузой в одну секунду.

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

## Документация

HTML-документация находится в `docs/html` - открывается `docs/html/index.html` ([ссылка](docs/html/index.html)).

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
