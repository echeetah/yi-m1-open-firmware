# REA-проход 2 (REA CLI): identity-кросс-проверка, границы REA-метода, финальный ответ по IPL-верификации

Дата: 2026-10-25. Второй независимый агент (`ipl-auditor`), задача `task-53`, направление B, продолжение
[REA_IPL_VERIFY_REA_FIRST_PASS_RU.md](REA_IPL_VERIFY_REA_FIRST_PASS_RU.md). Read-only; прибор не подключён,
на камеру ничего не отправлялось. Теги: `[Статически]` / `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

**Итог прохода 2:** `[Статически]` REA CLI в этой среде даёт только **identity/inventory** (Ghidra/Hopper/IDA
отсутствуют, objdump-провайдер EPERM, binwalk/unblob требуют Linux); все четыре ELF-обёртки
(`ipl/text/rodata/data`) успешно идентифицированы REA (`inspect-artifact`, evidence_id в §1). Это
positive control REA-метода. Ответ по существу: **собственной независимой проверки main в IPL НЕТ** —
только структурные проверки (`0x230000cc`, `0x23004194`, `0x23003ff8`, `0x230039c0`, `0x23003c48`,
`0x23003ea8`); сумма длин в `0x23003ff8` ни с чем не сравнивается; строк/циклов суммы/CRC/хеша и вызова
SUM32-верификатора main `0x0010f940` в IPL нет. Граница: **нет в IPL ≠ нет в BootROM (маск-ROM,
статически недоступен)**.

## 1. REA-identity кросс-проверка (positive control)

`[Статически]` `inspect-artifact` на всех обёртках дал успешные Evidence-записи:

| артефакт | REA evidence_id | SHA-256 |
|---|---|---|
| `/tmp/m1elf/ipl.elf` | `ev_e5888041eeb0bbba6e553d243e61043b963309381ef4ac490ea8e8b7f914cd41` | `407cf6332bb692203e4a9f4e7c0e705beb12094eaf0c6644f66d0b2ac3c53baa` |
| `/tmp/m1elf/text.elf` | `ev_2e061dfc239dfe0520ea2cd0eafd61663faa70d624c68434702898de11a3a18b` | соответствует `derived/trusted/text.decompressed` (`d4473ea2…df65`) |
| `/tmp/m1elf/rodata.elf` | `ev_dea54f8e3428b9b8727b731c5b41bf4013b7f8402a17d0bedac210ae02f7accd` | соответствует `rodata.decompressed` (`128e19ea…7fea`) |
| `/tmp/m1elf/data.elf` | `ev_dd07bb544f762eaeb3dae64c51341e4ca28d54076090e9a870c2ceadec8e091f` | соответствует `data.decompressed` (`0938ef22…71a4`) |

`[Статически, fallback с пометкой]` `ipl.elf` — обёртка: section `.data` `addr=0x23000000`, `size=0x1c000`
(114688 B), SHA содержимого `3db167df1311dbd3b325a516588499100fe8ed111ad3d6162aae904648d8d3fb` =
SHA `evidence/rea/ipl-main-payload.bin`; сырой IPL 131072 B, SHA `3513946d8068f6a0…012dc4`.
Маппинг raw→VMA: `VMA = 0x23000000 + (raw − 0x4000)`; stub `[0,0x4000)` — 4 идентичные копии.

## 2. Границы REA-метода (для этого вопроса)

`[Статически]` REA CLI запускается (rea 6.5.0, Node 24.12.0), но `doctor` → `healthy:false`,
`environment_healthy:false`, `providers` → `open:false`, доступны только `native-macos`,
`rea-artifact-graph`, `rea-dotnet-static`, `sqlite`. Значит:

* **нельзя** получить дизассемблирование/декомпиляцию/поиск/чтение памяти: `search-bytes`, `read-bytes`,
  `function`, `decompile`, `xrefs`, `search`, `address-to-file-offset` → `provider_unavailable`
  (`candidate_ids=[ghidra,hopper,ida]`, `ghidra not_configured`);
* `inspect-with-objdump` → `access_denied` (`details.path="objdump"`, `system_code="EPERM"`,
  `boundary="filesystem-read"`) — провайдер не может запустить objdump;
* `inspect-firmware-regions` → `capability_unavailable` (нужен Linux + `REA_BINWALK_COMMAND`);
  `extract-firmware` → `capability_unavailable` (нужен Linux + `REA_UNBLOB_COMMAND`);
* `evidence-export` отдельной Evidence-записи → `invalid_request` (нужен session bundle из MCP
  `export_evidence_bundle`).

`[Статически]` Поэтому код-уровень проверялся **fallback** Capstone/ELF-разбором (помечено везде), а REA
дал независимую identity/инвентаризацию. Это ограничение среды, а не вывод о коде.

## 3. Финальный ответ по проверке (с адресами/байтами)

`[Статически]` **В IPL нет собственной независимой проверки main/`FIRMWARE.BIN`.** Есть только
структурные проверки/загрузка:

* `0x230000cc` (`f04d2de9 push {r4-r8,sl,fp,lr}`) — config loader → `0x23004194`;
* `0x23004194` (`f0442de9`) — поиск partition-записи по типу/магии:
  `0x230041c0–0x230041fc`: `cmp r3,sl` / `cmp r3,ip` (сравнение с литералами), это **не** проверка
  содержимого main;
* `0x23003ff8` (`f04c2de9`) — walk/direct selector: `0x23003fac–0x23003fb8`
  (`bl 0x23000c80; add r6,r6,r2`) накапливает **сумму длин** секций; `0x23003fdc–0x23003ff0`
  (`mov fp,r6; … mov r2,fp; mov r0,r2; add sp,#0x18; pop …`) возвращает её **без сравнения** —
  это не верификатор;
* `0x230039c0` (`f04d2de9`, section transfer) — переносит одну ROM-запись; проверки только структурные
  (`0x23003a40: tst r0,#0x30`), возвращает 0; суммирования байтов нет;
* `0x23003c48` (`f04f2de9`, ROM-walk) и `0x23003ea8` (`f04d2de9`, direct helper) — загрузка записей.

`[Статически]` Признаки отсутствия верификатора:
* во всех 131072 байтах сырого IPL — **0 вхождений** ASCII `SUM=`, `LENGTH=`, `CRC`, `SHA`, `sign`,
  `verify`, `checksum`, `SUM32`;
* **0 вхождений** литерала `0x0010f940` (адрес SUM32-верификатора main) — IPL его не вызывает;
* полный census циклов сумм/CRC/хеша по загружаемым байтам — отрицательный (два прошлых независимых
  прохода: [FIRST](REA_IPL_OWN_VERIFY_FIRST_PASS_RU.md), [SECOND](REA_IPL_OWN_VERIFY_SECOND_PASS_RU.md));
* `[Статически]` main-верификатор `0x0010f940` — SUM32 (аддитивная сумма, не криптография) — **уже
  подтверждён ранее, здесь не перепроверялся**.

## 4. Граница BootROM (обязательно)

`[ГИПОТЕЗА/граница]` **«Нет проверки в IPL» не означает «нет проверки в BootROM».** BootROM — маск-ROM,
его образа нет и статически достать неоткуда; возможная проверка main/FIRMWARE.BIN может выполняться
в BootROM и/или аппаратном secure-boot блоке. Настоящий ответ — только о коде, присутствующем в
сохранённом IPL; поведение BootROM этим не проверено.

## 5. Значение для стратегии кастомной прошивки

`[Статически]` В сохранённом IPL барьера для модифицированного main нет: IPL проверит структуру
(partition-записи/длины), перенесёт секции и передаст управление. Единственный непроверяемый статически
барьер — BootROM/аппаратный уровень. Это **не доказывает** реализуемость кастомной прошивки; для ответа
нужен образ BootROM или живой эксперимент (с отдельным разрешением владельца).

## 6. Repro / evidence

Команды (все read-only, полные JSON в evidence): `doctor`, `providers`, `inspect-artifact ipl.elf`,
`inspect-with-objdump ipl.elf disassemble`, `search-bytes ipl.elf 70402de9 --start 0x23000000
--end 0x2301c000`, `read-bytes/function/address-to-file-offset/search/decompile/xrefs`,
`inspect-firmware-regions`, `extract-firmware`, `evidence-export`.

* [evidence/rea-ipl-rea-second-pass.json](../evidence/rea-ipl-rea-second-pass.json) — identity-кросс-проверка,
  границы REA-метода, финальный ответ/байты, BootROM-граница, repro.
* [evidence/rea-ipl-rea-first-pass.json](../evidence/rea-ipl-rea-first-pass.json) — проход 1 (среда, ошибки,
  якоря, absence-строки).
* [REA_IPL_VERIFY_REA_FIRST_PASS_RU.md](REA_IPL_VERIFY_REA_FIRST_PASS_RU.md) — проход 1.

## 7. Критика собственного вывода

1. `[Статически]` Ключевой вывод (нет IPL-верификатора) опирается на fallback-анализ и прошлые
   независимые проходы, а не на REA-дизассемблирование — REA-провайдеры в этой среде недоступны
   (точные ошибки зафиксированы, чтобы это было проверяемо).
2. `[Статически]` «Сумма длин без сравнения» в `0x23003ff8` — вывод по инструкциям `0x23003fac–0x23003ff0`;
   альтернативное использование возврата вызывающим (`0x23003ff8` → `0x23004194` chain) не показывает
   сравнения, но полная межпроцедурная проверка здесь не переоткрывалась.
3. `[ГИПОТЕЗА]` Аппаратный secure-boot/BootROM может проверять main — статически недоступно.
4. `[Проверено на камере: нет]` Ничего не отправлялось; живой канал не использовался.

## 8. Финальная сводка

| Вопрос | Ответ |
|---|---|
| REA CLI работает? | да, rea 6.5.0; но `doctor` unhealthy, провайдеры анализа отсутствуют |
| REA identity IPL? | да: `ipl.elf` `ev_e5888041…`, SHA `407cf633…`; payload SHA `3db167df…`; raw IPL SHA `3513946d…` |
| REA disassembly/search? | нет: `provider_unavailable` (ghidra/hopper/ida), objdump — `access_denied` EPERM |
| Своя проверка main в IPL? | **нет** (только структурные проверки; сумм/CRC/хешей и вызова `0x10f940` нет) |
| Граница | **нет в IPL ≠ нет в BootROM** (маск-ROM статически недоступен) |
