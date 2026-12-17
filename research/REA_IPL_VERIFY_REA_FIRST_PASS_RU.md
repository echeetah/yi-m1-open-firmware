# REA-проход 1 (REA CLI): есть ли у IPL собственная независимая проверка main/`FIRMWARE.BIN`?

Дата: 2026-10-25. Второй независимый агент (`ipl-auditor`), задача `task-53`, направление B. Read-only;
прибор не подключён, на камеру ничего не отправлялось. Метод — **REA CLI** (`npm_config_cache=/tmp/rea-npm-cache
npx -y rea-agents@6.5.0 …`) как независимый от Python+Capstone; где REA-провайдеры недоступны — fallback
Capstone/ELF-разбор с явной пометкой. Теги: `[Статически]` / `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

**Короткий ответ:** `[Статически]` **собственной независимой проверки main/`FIRMWARE.BIN` в IPL нет** —
ни цикла суммы/CRC/хеша по загружаемым байтам, ни сравнения с ожидаемым значением. IPL делает только
**структурные** проверки (partition-записи, типы, длины) и передаёт управление. Это **не доказывает**
отсутствие проверки в **BootROM (маск-ROM)** — он статически недоступен; граница зафиксирована в §6.
`[Статически]` REA CLI в этой среде **не может** анализировать код: провайдеры Ghidra/Hopper/IDA отсутствуют,
objdump-провайдер заблокирован EPERM, search-bytes — `provider_unavailable`; поэтому REA-часть даёт
только **identity/inventory** (`inspect-artifact`), а код-уровень проверен fallback'ом (с пометкой).
SUM32-верификатор main `0x0010f940` — уже подтверждён ранее (не переделывается).

## 1. Проверка среды REA (факты, точные ошибки)

`[Статически]` `rea-agents@6.5.0` запускается (Node 24.12.0). `rea doctor`: `healthy:false`,
`environment_healthy:false`; анализ-провайдеры отсутствуют:
`ghidra: missing_analysis_engine (GHIDRA_INSTALL_DIR is not set)`, `hopper: missing_analysis_engine`,
`ida-registration: missing_analysis_engine`, `jadx: missing_analysis_engine`; `providers` → `open:false`,
доступные capability-провайдеры: `native-macos`, `rea-artifact-graph`, `rea-dotnet-static`, `sqlite`.

`[Статически]` Точные результаты команд (полные JSON — в evidence):

| команда | результат |
|---|---|
| `inspect-artifact <raw IPL>` | exit=1, `target_unavailable` / `unsupported_target`: «Cannot open artifact: unsupported binary format.» (`file_format_rejected`) |
| `inspect-artifact /tmp/m1elf/ipl.elf` | exit=0, `evidence_id ev_e5888041eeb0bbba…`, SHA-256 `407cf6332bb692203e4a9f4e7c0e705beb12094eaf0c6644f66d0b2ac3c53baa`, format `elf`, architecture `null` |
| `inspect-with-objdump ipl.elf file_headers|disassemble` | exit=1, `access_denied`/`unavailable`: «Host filesystem permissions denied read access…», `details.path="objdump"`, `system_code="EPERM"`, `boundary="filesystem-read"` |
| `search-bytes ipl.elf 70402de9 …` | exit=1, `provider_unavailable`; `operation=search_bytes`, `candidate_ids=[ghidra,hopper,ida]`, отказ `ghidra not_configured` |
| `read-bytes`, `function`, `address-to-file-offset` | exit=1, `provider_unavailable` (те же кандидаты) |
| `search`, `decompile`, `xrefs` | exit=1, `provider_unavailable` (`search_strings`, `procedure_pseudo_code`, `xrefs`) |
| `inspect-firmware-regions <IPL>` | exit=1, `capability_unavailable`: «requires Linux and an absolute REA_BINWALK_COMMAND path…» (`provider_id=binwalk`) |
| `extract-firmware <IPL> <outdir>` | exit=1, `capability_unavailable`: «requires Linux and an absolute REA_UNBLOB_COMMAND path…» (`provider_id=unblob`) |
| `evidence-export` | exit=1, `invalid_request`: «Expected an Evidence bundle with records and manifest arrays, but this JSON is one Evidence record…» (нужен session bundle из MCP `export_evidence_bundle`) |

`[Статически]` Вывод по методу: **REA в этой среде не даёт дизассемблирования/поиска/декомпиляции**;
единственные работающие REA-операции — `inspect-artifact` (identity/inventory ELF), `providers`, `doctor`.
Поэтому «независимость REA» здесь ограничена **идентификацией артефакта**, а код-уровень ниже — fallback
Capstone/ELF-разбор (помечено).

## 2. REA positive control — identity и обёртка IPL

`[Статически]` REA `inspect-artifact` подтвердил identity `ipl.elf`:
`ev_e5888041eeb0bbba6e553d243e61043b963309381ef4ac490ea8e8b7f914cd41`, SHA-256
`407cf6332bb692203e4a9f4e7c0e705beb12094eaf0c6644f66d0b2ac3c53baa`.

`[Статически, fallback с пометкой]` Разбор ELF `ipl.elf` (REA архитектуру не определил, `architecture:null`):
`ET_EXEC`, `EM_ARM`, section `.data`: `addr=0x23000000`, `off=0x34`, `size=0x1c000` (114688 B);
SHA-256 содержимого `.data` = **`3db167df1311dbd3b325a516588499100fe8ed111ad3d6162aae904648d8d3fb`** = SHA-256
`evidence/rea/ipl-main-payload.bin` — обёртка верна. Сырой IPL: 131072 B,
SHA-256 `3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4`; `[0,0x4000)` — четыре
побайтно одинаковые 4-КиБ stub-копии (проверено). Маппинг: payload raw `0x4000` → VMA `0x23000000`.

`[Статически, fallback]` Якоря (байты): `0x23000408 = 70402de9` (`push {r4,r5,r6,lr}`, вход IPL);
`0x230000cc = f04d2de9` (config loader); `0x23000c70 = 00c0a0e1` (`mov ip,r0`), `+4: 08109ce5`
(`ldr r1,[ip,#8]`); `0x23000c80/90` — такие же геттеры; `0x230039c0 = f04d2de9` (section transfer);
`0x23003c48 = f04f2de9` (ROM-walk); `0x23003ea8 = f04d2de9`; `0x23003ff8 = f04c2de9`;
`0x23004194 = f0442de9` (partition-record lookup). Совпадает с позитивным контролем из прошлой IPL-задачи.

## 3. Что реально проверяет IPL (по коду)

`[Статически]` В IPL есть только структурные проверки/загрузка:

* `0x230000cc` (config loader) → `0x23004194` (поиск записи по типу/магии в таблице разделов) →
  `0x23003ff8` (walk `0x23003c48` или direct `0x23003ea8`) → `0x230039c0` (перенос одной ROM-записи);
* **`0x230039c0`** — section-transfer: читает запись в память, проверки только структурные
  (`tst r0,#0x30` на 0x23003a40 и т.п.), возвращает 0; **суммирования/сравнения байтов нет**;
* **`0x23003ff8`** — накапливает **сумму длин** секций (`0x23003fac–0x23003fb8: bl 0x23000c80; add r6,r6,r2`)
  и возвращает её без сравнения (`0x23003fdc–0x23003ff0: mov r2,fp; mov r0,r2; … pop`);
  `0x23003fe0–0x23003fe4` — `0x23003c1c` + `0x2300c774` (служебное), не верификатор;
* **`0x23004194`** — сравнение типа/магии partition-записей (`0x230041c0–0x230041fc`: `cmp r3,sl`,
  `cmp r3,ip` с литералами), не проверка содержимого.

`[Статически]` **Признаки отсутствия верификатора:** во всём сыром IPL (131072 B) нет ASCII-строк
`SUM=`, `LENGTH=`, `CRC`, `SHA`, `sign`, `verify`, `checksum`, `SUM32` (0 вхождений); нет литерала
`0x0010f940` (адрес SUM32-верификатора main) — т.е. IPL не вызывает main-верификатор и не содержит
строк-сообщений о провале проверки. Это согласуется с прошлыми независимыми проходами
([REA_IPL_OWN_VERIFY_FIRST_PASS_RU.md](REA_IPL_OWN_VERIFY_FIRST_PASS_RU.md),
[REA_IPL_OWN_VERIFY_SECOND_PASS_RU.md](REA_IPL_OWN_VERIFY_SECOND_PASS_RU.md)): полный census сумм/CRC/хеш-циклов
дал отрицательный результат; SUM32 main `0x0010f940` — часть main-образа, не IPL.

## 4. Ответ

`[Статически]` **Собственной независимой проверки main/`FIRMWARE.BIN` в IPL нет.** Есть только
структурные проверки таблицы разделов/типов/длин (`0x230000cc`, `0x23004194`, `0x23003ff8`, `0x230039c0`,
`0x23003c48`, `0x23003ea8`); сумма длин в `0x23003ff8` ни с чем не сравнивается; строк/циклов
суммы/CRC/хеша и вызова `0x10f940` в IPL не найдено.

`[ГИПОТЕЗА/граница]` **«Нет в IPL» ≠ «нет в BootROM»**: BootROM — маск-ROM, статически недоступен
(его образ отсутствует); возможная проверка main может выполняться в BootROM или аппаратном secure-boot
блоке и статически по IPL не проверяема. Этот вывод — только о коде, присутствующем в сохранённом IPL.

## 5. Что даёт это для стратегии кастомной прошивки

`[Статически]` Если проверка main выполняется только в main-верификаторе `0x10f940` (SUM32, не крипто),
а IPL своей проверки не имеет, то с точки зрения IPL модифицированный main может быть передан дальше;
блокирующим остаётся только BootROM/аппаратный уровень, который статически проверить нельзя. Практическая
реализуемость кастомной прошивки **не доказана** (нужен BootROM или живая проверка), но IPL-барьера в
сохранённом образе нет.

## 6. Границы

1. `[Статически]` REA-провайдеры недоступны — код-уровень проверен fallback Capstone/ELF-разбором;
   «независимость» REA ограничена identity/inventory (это честная граница среды).
2. `[Статически]` Анализ — по сохранённому IPL (stub raw 0..0x4000 + payload VMA 0x23000000..0x2301c000);
   BootROM/маск-ROM отсутствует.
3. `[ГИПОТЕЗА]` Скрытая проверка может жить в MMIO/аппаратном блоке (не в коде IPL) — как и раньше,
   не проверяемо статически.

## 7. Критика собственного вывода

1. `[Статически]` «Проверки нет» — вывод по коду IPL + отсутствию строк/литерала `0x10f940`; он не
   проверяет поведение аппаратного secure-boot и BootROM, это явная граница.
2. `[Статически]` Fallback-разбор не является REA-анализом; REA identity подтверждает только артефакт
   (SHA/размер). Все провайдерные ошибки зафиксированы точными JSON, чтобы это было проверяемо.
3. `[ГИПОТЕЗА]` Возможна межпроцедурная проверка, размазанная по нескольким функциям IPL; прошлые два
   независимых прохода (перепись циклов сумм/CRC/хеша) её не нашли; здесь это не переоткрывалось.
4. `[Проверено на камере: нет]` Ничего не запускалось на камере; живой канал не использовался.

## 8. Evidence

* [evidence/rea-ipl-rea-first-pass.json](../evidence/rea-ipl-rea-first-pass.json) — REA-среда, точные
  ошибки команд, identity (raw IPL/payload/ipl.elf SHA), fallback-якоря, absence-строки, граница BootROM.
