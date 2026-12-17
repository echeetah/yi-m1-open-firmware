# REA-проход 1: проверка main в IPL — независимый слой REA (task-56)

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент (`uart-debug-auditor`), team task `task-56` — кросс-проверка B к `task-53`. **Отчёты task-53/task-55 не открывались.** Read-only, офлайн. **[Проверено на камере: нет.]**

Инструменты: REA CLI `rea-agents@6.5.0` (`npm_config_cache=/tmp/rea-npm-cache npx -y`), fallback — GNU `arm-none-eabi-objdump` 2.46.1 + Capstone 5.0.7. IPL: `../agent-tasks/work/unpack_original/firmware.bin.2.IPL` (131072 Б, SHA-256 `3513946d…012dc4`), payload VMA `0x23000000` (raw offset `0x4000`, 114688 Б, SHA-256 `3db167df…d8d3fb`).

Evidence: [rea-ipl-rea-x-first-pass.json](../evidence/rea-ipl-rea-x-first-pass.json).

## 1. REA-слой: что реально получилось (а)

`[Статически]` `rea doctor`: `healthy=false`, **ни одного analysis-провайдера** (ghidra `not_configured`, hopper `executable_missing`, ida `not_configured`). `rea capabilities`: artifact-graph/native-macos доступны, native analysis — нет.

### 1.1. `inspect-artifact` на IPL

```json
{"error":"Analysis failed","code":"target_unavailable","category":"unsupported_target",
 "message":"Cannot open artifact: unsupported binary format.",
 "details":{"reason":"unsupported binary format","constraint":"file_format_rejected"}}
```

`[Статически]` Raw IPL (нет контейнерного заголовка, начинается с ARM-векторов `18 f0 9f e5`) REA отвергает как artifact. **Positive control REA-слоя:** та же REA на ELF-обёртке `/tmp/ipl-main.elf` (те же байты payload) отработала успешно: `format=elf`, `subject.sha256=0b5bbd25…`, `provider=rea-artifact-graph`. Т.е. REA-слой в среде рабочий, но (1) raw IPL для него не artifact, (2) содержательного анализа провайдерами нет.

### 1.2. `extract-firmware`

`[Статически]` Любой вариант (весь файл; `--offset 16384 --length 114688`) → 
`capability_unavailable`: *«This integration requires Linux and an absolute REA_UNBLOB_COMMAND path to the caller-supplied tool»* (`provider_id=unblob`). Ограничение среды macOS: unblob недоступен, REA его не скачивает.

### 1.3. `address-to-file-offset`

`[Статически]` `address-to-file-offset IPL 0x23000408 --target-format raw-binary --architecture arm --entry-point 0x23000000` → `provider_unavailable` (category unavailable). Детали: ghidra `not_configured`; hopper `executable_missing` + `target_format_unsupported` (raw-binary требует Ghidra); ida `not_configured` + `target_format_unsupported`. Т.е. без провайдера mapping адрес→offset для raw IPL невозможен; используем арифметику raw offset (payload = файл `0x4000+addr-0x23000000`), помечено как fallback.

### 1.4. `evidence-export`

`[Статически]` `evidence-export <любой не-REA JSON> <out>` → `evidence_integrity_mismatch`: *«Evidence bundle does not match the bundle schema at artifacts: Invalid input: expected array, received undefined (7 more issues)»*. Команда существует, но принимает только канонический REA-bundle; экспортировать собственную evidence-запись через неё нельзя (ограничение, зафиксировано).

### 1.5. Провайдерные команды

`[Статически]` `inspect-with-objdump`, а также `search-bytes`, `function`, `decompile`, `xrefs`:

* `inspect-with-objdump IPL file_headers` → **`access_denied`**: `{"operation":"inspect_with_objdump","path":"objdump","system_code":"EPERM","boundary":"filesystem-read"}` — то же и для ELF-контроля, т.е. среда (sandbox) не даёт запустить `objdump` из REA;
* `search-bytes` / `function` / `decompile` / `xrefs` (все с `--target-format raw-binary --architecture arm --entry-point 0x23000000`) → **`provider_unavailable`** с rejections `ghidra not_configured`, `hopper executable_missing`, `ida not_configured` (и hopper/ida не поддерживают raw-binary без Ghidra).

**Итог (а):** REA дала только identity-уровень (ELF-обёртка). Содержательный анализ IPL через REA в этой среде невозможен; ниже — явно помеченный fallback.

## 2. Структура IPL (fallback, для вопроса b)

`[Статически]` Raw IPL: vector table (`18 f0 9f e5`), payload по raw `0x4000` → VMA `0x23000000`. Payload начинается строками-баннером (`@VRIEV9XES1.0`, `PURENAND`, `1`, `8t`, `DEBUG_BUILD`, `[Feb 10 2016][10:30:54]`), код — с `0x23000060`.

`[Статически]` Boot flow:

* **entry `0x23000408`** (`f0 40 2d e9` push {r4,r5,r6,lr}; `e24ddf62` sub sp,#392): `0x2300027c` init (BootROM-структура из `0x2300f700`), `0x23000398` печать boot info, `0x2300180c` strap-bit, `0x23000c14` (mode 3) reloc-callback, `0x230048d8` MPU, `0x230048c0` cache off;
* **`0x2300283c` — валидация заголовка**: `[hdr] == 0x49455040 ("@PEI")`, иначе код 1; `[hdr+8] <= 0x20`, иначе код 2;
* **`0x230000cc` — загрузка и передача управления**: `0x23004194` (секции по типам), `0x23003834` (strap/ASIC-id → тип образа), `0x23003ff8` (загрузка секции), `0x23002740` (поиск секции), `0x23000060` (resolve `.ver_table`/`.media_init_data`), `0x23000b84` (копия 65-байтного баннера), затем `ldr r8,[params+0x24]`; `blx r8` — **entry из BootROM-структуры**, не из образа;
* **`0x23003ff8`**: печать `loading [%08lx:%8s] ......`, загрузка через `0x23003ea8`/`0x23003c48`, таймер, печать `0x%08lx bytes in %d usec.` (r4 = число 512-байтных секций);
* **`0x23003ea8`**: цикл по секциям, `r6 += size` (`0x23000c80`) — это **подсчёт размера в секторах**, не контрольная сумма; `0x23003c48`/`0x230039c0` — те же загрузки через callback `[params+0x20]` с релокацией указателей (`0x2300399c`: +0x40000000).

`[Статически]` Getters (positive control): `0x23000c70` → `[r0+8]`, `0x23000c80` → `[r0+0xc]`, `0x23000c90` → `[r0+0x10]`; используются в boot path (`0x23003d90`, `0x23003fe0`, `0x23003a3c`).

## 3. Есть ли проверка main/FIRMWARE.BIN в IPL? (b) — предварительно

`[Статически]` **Нет собственной проверки содержимого.** В payload IPL:

* строки `SUM=`, `LENGTH=`, `CRC`, `SHA`, `MD5`, `checksum`, `verify` — **0 вхождений** (363 printable-строки ≥4 символов, скан case-insensitive; positive control: `loading [`, `bytes in`, `Instead, I'll load BOOT`, `Invalid Firmware?`, `Decode Error!` — находятся);
* констант CRC32/CRC32C/CRC16/SHA-1/SHA-256/MD5 и CRC-таблицы (`0x77073096`) — **нет**;
* в boot path нет вычисления и сравнения суммы: найдены только magic/версия заголовка, фильтры типов секций, strap/ASIC-id, релокации;
* `add r6,r6,r2` в `0x23003ea8` — счётчик секторов для печати bytes; `Decode Error!` — ошибка загрузки секции, не несовпадение суммы.

`[Статически]` Проверка update-контейнера — в **main app updater**: строки `LENGTH=`/`SUM=`/`VER=`/`DVR=` в `.rodata 0x54c1e4…`, SUM32-цикл `0x10fa00–0x10fa0c` (`ldrbhs; addhs sl,r3,sl; bhs`) и `cmp sl,[sp+4]` (`0x10fa14`). Сам контейнер `firmware.bin` начинается строкой `LENGTH=7370752 C59Y1 VER=M1INT DVR=Ver1.42 SUM=937595081 ND1 IPL PTBL`. **В IPL этих строк нет** → IPL не участвует в проверке update-файла.

## 4. Границы

* `[Статически]` BootROM физически отсутствует: вызовы `[params+0x20]`/`[params+0x24]` — это BootROM callbacks/entry; проверка могла быть **внутри BootROM**, и IPL-статикой это не исключается. Формулировка «нет в IPL ≠ нет в BootROM» — обязательна.
* `[Статически]` REA-провайдеры недоступны (EPERM/`provider_unavailable`), `extract-firmware` требует unblob/Linux; поэтому «независимый REA-анализ» ограничен identity ELF-обёртки, а содержательные выводы — fallback objdump/Capstone (помечено).
* `[Проверено на камере: нет]` Живых чтений/замеров не было.

## 5. Критика собственного вывода

1. `[Статически]` Отрицательный ответ по IPL опирается на: (1) полный string/constant scan payload; (2) ручной разбор boot path и его прямых callees; (3) эвристический loop-scan (17 кандидатов, все классифицированы как strcmp/копирование/lookup/печать). Нестандартный алгоритм без `cmp`/`add` теоретически мог быть пропущен, но профильных констант/таблиц CRC/SHA/MD5 нет.
2. `[ГИПОТЕЗА]` `[hdr+8] <= 0x20` интерпретируется как версия/счётчик секций; код сравнивает только число, семантика поля не доказана.
3. `[Статически]` «Проверки нет» относится к IPL; наличие/отсутствие проверки в BootROM недоступно статике (бинарника BootROM нет).
4. `[Статически]` REA не смогла дать анализ (кроме identity ELF): вывод про `EPERM`/`provider_unavailable` — ограничение среды, не свойство прошивки; это нужно явно писать в итогах, чтобы не выдавать за «REA подтвердила».
5. `[Проверено на камере: нет]` Всё офлайн.

## 6. Evidence

* [evidence/rea-ipl-rea-x-first-pass.json](../evidence/rea-ipl-rea-x-first-pass.json) — точные коды/сообщения REA-команд, identity IPL/payload, структура boot path, результаты string/constant scan, positive controls, границы.
* Команды:
  ```sh
  npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 doctor --format json
  npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 inspect-artifact ../agent-tasks/work/unpack_original/firmware.bin.2.IPL
  npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 inspect-with-objdump ../agent-tasks/work/unpack_original/firmware.bin.2.IPL file_headers
  npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 address-to-file-offset ../agent-tasks/work/unpack_original/firmware.bin.2.IPL 0x23000408 --target-format raw-binary --architecture arm --entry-point 0x23000000
  arm-none-eabi-objdump -b binary -m arm -D --adjust-vma=0x23000000 --start-address=0x23000408 --stop-address=0x23000540 /tmp/ipl-main.bin
  ```
