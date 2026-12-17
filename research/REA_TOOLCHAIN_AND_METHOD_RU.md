# REA_ toolchain и метод (общая памятка прохода §20)

Дата: 2026-10-24, Europe/Belgrade. Роль: второй независимый исследовательский агент (§20 `NEXT_RESEARCH_DIRECTIVE.md`).
Статус: инфраструктурная памятка, **не** исследовательский результат. Все проходы с префиксом `REA_` ссылаются на этот файл, чтобы не дублировать описание среды.

## 1. Что читаем и что нельзя трогать

- Источник кода: `derived/trusted/{text,rodata,data}.decompressed` — **только чтение**, SHA-сверенный эталон (`derived/trusted/MANIFEST.json`).
- IPL: `../agent-tasks/work/unpack_original/firmware.bin.2.IPL` (131 072 байт, SHA-256 `3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4`) и производный `evidence/rea/ipl-main-payload.bin` (114 688 байт, SHA-256 `3db167df1311dbd3b325a516588499100fe8ed111ad3d6162aae904648d8d3fb`, raw offset `0x4000`).
- Карта VMA: `text` offset 0 ↔ VMA `0x00002000`; `rodata` offset 0 ↔ `0x0043f800`; `data` offset 0 ↔ `0xc09b0000`; IPL payload offset 0 ↔ VMA `0x23000000` (обоснование: `research/ipl_decode_contract.md`, boot stub).
- Запрещено: писать в `derived/trusted/*`, патчить образ, предлагать действия на камере. Патч — только спецификация (адрес/логика/размер), не применение.

## 2. REA CLI: что работает и что заблокировано в этой сессии

Пакет: `npx -y rea-agents@6.5.0` (версия CLI 6.5.0). Обычный `npx` падает с `EPERM` на `~/.npm/_cacache`; обход — отдельный кэш:

```sh
npm_config_cache=/tmp/rea-npm-cache npm_config_logs_dir=/tmp/rea-npm-logs \
  npx -y rea-agents@6.5.0 <command> [args] --format json
```

Обёртка `/tmp/rea` делает это же. `rea doctor`: Node 24.12.0 ок; **Ghidra/Hopper/IDA отсутствуют**, `GHIDRA_INSTALL_DIR` не задан, Java runtime в системе нет.

- **Работает**: target-free команды на чистом JS, в частности `inspect-artifact` (даёт `evidence_id`, SHA-256, формат; проверено на `/tmp/m1elf/ipl-main.elf`, exit 0).
- **Заблокировано**: все провайдерные команды (`inspect-with-objdump`, `search-bytes`, `function`, `xrefs`, `decompile`, ...). Все они падают на этапе запуска внешнего процесса:

```json
{"code":"access_denied","category":"unavailable",
 "message":"Host filesystem permissions denied read access to the selected path.",
 "details":{"operation":"inspect_with_objdump","path":"/bin/echo","system_code":"EPERM","boundary":"filesystem-read"}}
```

  Контроль: тот же запуск, что делает REA, из Node (`execFileSync('/opt/homebrew/bin/arm-none-eabi-objdump',['--version'])`) проходит; `REA_OBJDUMP_COMMAND=/bin/echo` падает так же. Вывод: провайдерный запуск блокируется слоем process-ownership/private-runtime REA под песочницей DSH, а не отсутствием objdump. Это ограничение среды, а не выбор метода; в отчётах фиксировать явно.

## 3. Независимый инструментальный путь (основной для проходов)

GNU binutils `arm-none-eabi-objdump` (`/opt/homebrew/bin/arm-none-eabi-objdump`) — независим от Python+Capstone тулинга основного агента и от Ghidra-снимков. Сырой файл оборачивается в ELF с нужной базой, чтобы адреса в листинге сразу были VMA:

```sh
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --change-section-address .data=0x00002000 derived/trusted/text.decompressed /tmp/m1elf/text.elf
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --change-section-address .data=0x0043f800 derived/trusted/rodata.decompressed /tmp/m1elf/rodata.elf
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --change-section-address .data=0xc09b0000 derived/trusted/data.decompressed /tmp/m1elf/data.elf
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --change-section-address .data=0x23000000 evidence/rea/ipl-main-payload.bin /tmp/m1elf/ipl-main.elf
arm-none-eabi-objcopy -I binary -O elf32-littlearm -B arm \
  --change-section-address .data=0x00000000 ../agent-tasks/work/unpack_original/firmware.bin.2.IPL /tmp/m1elf/ipl-full.elf
```

Готовые обёртки при старте лежат в `/tmp/m1elf/` (`text.elf`, `rodata.elf`, `data.elf`, `ipl-main.elf`, `ipl-full.elf`); если их нет — пересобрать командами выше. Важно: секция обёртки не помечена как код, поэтому `objdump -d` печатает пусто — использовать **`-D`**, и по возможности окно адресов:

```sh
arm-none-eabi-objdump -D --start-address=0x186100 --stop-address=0x186140 /tmp/m1elf/text.elf
```

Второй путь — собственные скрипты `python3` + `capstone` (5.0.7) для глобальной переписи; любой глобальный результат обязан быть подтверждён независимой оконной выборкой через GNU objdump (две разные реализации декодера). Evidence: сохранять команду, SHA входов, найденные адреса/байты в `evidence/rea-<тема>-<проход>.json`.

## 4. Положительный контроль (обязателен перед любым «не найдено»)

Для IPL: getter'ы `0x23000c70/80/90` (`ldr r1,[ip,#8/0xc/0x10]`) и entry `0x23000408` — заведомо известные якоря из `research/ipl_decode_contract.md`; поиск байтов `00 00 00 23` (literal `0x23000000` в stub, raw `0x78`) и `08 04 00 23` (raw `0x80`) — положительный контроль поиска по сырому IPL. Для `text`: `<literal> c09cd0a8` встречается ровно один раз по смещению `0x1862b8` — это контроль метода поиска литералов.

## 5. Формат отчёта

Один отчёт на проход: `research/REA_<ТЕМА>_<N-Й>_PASS_RU.md`, по-русски, каждый вывод с тегом `[Статически]` / `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`, конкретные адреса и байты, ссылки на evidence-файлы, в конце раздел «Критика собственного вывода». Не трогать нумерацию основного агента и `research/MASTER_STATUS_RU.md`.
