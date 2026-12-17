# REA-проход 2: recovery/update — независимая верификация, исправление диапазона строк (task-62)

Дата: 2026-10-25, Europe/Belgrade. Второй проход `task-62` (кросс-проверка п.3; task-59 не открывался). Продолжение [прохода 1](REA_UPDATE_RECOVERY_CROSSCHECK_FIRST_PASS_RU.md). Read-only, офлайн. **[Проверено на камере: нет.]**

Evidence: [rea-recovery-x-second-pass.json](../evidence/rea-recovery-x-second-pass.json); проход 1: [rea-recovery-x-first-pass.json](../evidence/rea-recovery-x-first-pass.json).

## 1. Исправление диапазона из задания (b)

`[Статически]` Диапазон `0x47240–0x47460` из задания **неточен**. Фактически:

* `BAD FIRMWARE` `0x4763c`, `BAD TEBURE` `0x4764c`, `BAD FONTDATA` `0x47660`, `BAD NANDDATA` `0x47670`, `BAD EXTRA DATA` `0x47680`, `ERROR LOAD DATA` `0x47690`, `NO NAND DATA` `0x476a8`; рядом `FIRMWARE UPDATE` `0x472d4`, `TEBURE/FONTDATA VERSION` `0x472e4/0x472f4`, `NANDDATA VERSION` `0x4756c`. ADR-xref: `0x473f8→0x4763c`, `0x47400→0x4764c`, `0x47410→0x47660`, `0x47420→0x47680`, `0x4726c→0x472d4`.
* `PARTITION ERR` **`0x20a10`**, `FIRM UP ERR` `0x20a24`, `FIRMWARE UPDATE` `0x20a38`, `Please DO NOT turn off camera` `0x20a4c`, `Please DO NOT remove SD card` `0x20a74`, `BATTERY LOW` `0x20a00` — **другой экран**, функция ~`0x206xx–0x209xx`. ADR-xref: `0x20844→0x20a10`, `0x20850→0x20a24`, `0x20864→0x20a38`, `0x2087c→0x20a4c`, `0x20894→0x20a74`.

`[Статически]` Контекст второго экрана: он рисует предупреждения обновления (UI-вызовы `0xc1424`/`0x3fd808` и др.), затем **вызывает updater `0x208ac: bl 0x10fe50`**; при `r0 != 1` идёт ветка `0x2082c`: если `r0 == -4` → `PARTITION ERR`, иначе → `FIRM UP ERR`, после чего бесконечный цикл (`b .`) — т.е. это **экран ошибки апдейтера в уже работающей main**, а не boot/recovery.

`[Статически]` Оба экрана (`0x471e4` и `0x206xx`) — код main app (VMA `.text`); в IPL-payload этих строк нет (0 вхождений). Positive controls: ADR-метод находит и `BAD FIRMWARE` (`0x473f8`), и `PARTITION ERR` (`0x20844`), и известную boot-строку IPL `"Invalid Firmware?"` (литерал `0x23000570→0x2300cb48`).

## 2. Boot-сторона: что подтверждено побайтово (a)

`[Статически]` IPL:

* `0x2300283c`: `[hdr]==0x49455040 "@PEI"` (иначе код 1), `[hdr+8] <= 0x20` (иначе код 2) — больше проверок заголовка нет;
* `0x23003834`: ожидание strap-регистров `0x22000308/0x2200030c` (до `0x80000` итераций), чтение strap-полей (`0x23003588`, `0x230035c0`), запись бита в `0x22000314`→`0x2300d42c`; по маскам возвращает `0x10000010 (BOOT)` или `0x10000012 (FIRM)`; имена: `0x2300d1e0: 0x10000010→"BOOT"`, `0x10000012→"FIRM"`;
* `0x23000164`: **recovery-fallback**: при ошибке `0x23003ff8(FIRM)` печать `"Instead, I'll load BOOT for you.\n"` (`0x2300cb24`), повторная загрузка с типом BOOT;
* `0x2300399c`: релокация (`+0x40000000` при top-nibble 0; иначе сравнение с `0xfffffe01`) — не контроль целостности;
* `0x230000cc`: entry из `[params+0x24]`, данные через callback `[params+0x20]`.

`[Статически]` **Флага «update in progress» IPL не читает**: в payload 363 printable-строки, 0 вхождений токенов `update/recovery/pending/rollback/flag/progress/erase/program`; найденные boot-токены — только `.boot_text/.boot_rodata/.boot_data`, `BOOT`, `"Invalid Firmware?"`, `"Instead, I'll load BOOT"`. Проверки содержимого FIRM (SUM/CRC/подпись) нет (task-56, перепроверено).

## 3. PTBL: единственная запись FIRM (c)

`[Статически]` PTBL: magic `0x49455040`, version 1, count 13, записи по 24 Б с offset `0x0c`. Типы: BOOT, USER, DEBUG, ARM926_1/2/3, DATA0–3, CAMDEF, CAMADJ, **FIRM (0x10000012)**. `FIRM` встречается **ровно один раз**: entry12 = `{0x10000012, 0, 1, 0, offset=0x10200, size=0x23600}`. Второго слота/резервной копии нет; типа NVRAM нет; active/staging-флагов не видно. Positive control: PTBL[0:4] = `40 50 45 49` = `@PEI` — та же магия, которую проверяет IPL.

## 4. Updater: порядок и отсутствие постоянного флага (c/d)

`[Статически]` `0x10fe50`:
1. читает `FIRMWARE.BIN` (inline-строка `0x1101e4`, ADR из `0x10feb0`);
2. `0x10ff88/0x10ff8c: bl 0x10f940` — **SUM32-проверка до любой записи**; при ошибке — возврат без записи;
3. только после успеха: `0x11002c–0x110060` цикл по секциям → `0x110054: bl 0x10f6a8` (switch по индексу 0/1/3/5/10 → FS/NAND-хелперы `0x2ea6c/0x2ea84/0x2ea90/0x2eadc/0x110490`);
4. `0x1100f4: bl 0x10fdc0` — финализация/reboot (`0x10fdc0` → `0x110554`, `[0xc14038e4+0x390]=1`, … `0x10fe40`: sleep + бесконечный цикл).

`[Статически]` **Постоянного флага «update in progress» не найдено**: состояние живёт в RAM (`0xc151388c`, `0xc1401074+0xb4`); IPL его не читает; строки `NVRAM` в образах — BCM4343 WiFi-прошивка (rodata `0x4ce911/0x5183ae` и дубли), не система камеры.

`[Статически]` Граница: порядок erase→program внутри FS/NAND-слоя (ниже `0x2ea6c/0x2ea84/0x2ea90/0x2eadc`) до MMIO не трассирован.

## 5. (d) Итог: защита при обрыве питания

`[Статически]` **Atomic commit/rollback не найдено; риск HIGH / защита не установлена.**

* SUM32 проверяется **до** записи — обрыв питания в середине записи этим не покрыт;
* в PTBL одна запись FIRM, нет второго слота/staging; запись идёт в целевые разделы без commit-шага; после записи — reboot;
* нет флага незавершённого апдейта и его проверки при загрузке; IPL проверяет только magic/версию/типы секций, не содержимое;
* частичная защита — **BOOT-fallback** (`0x23000164`) при ошибке загрузки FIRM. Но он не срабатывает, если частично записанный FIRM формально читается (магия/секции), и способность BOOT-образа восстановить FIRM статикой не доказана (BOOT ~1 КБ; его логика отдельно не трассирована).

**Вывод для решения владельца:** при планируемом live-тесте границы BootROM (намеренно повреждённый, SUM32-корректный main) неудачная запись main, судя по статике, **не имеет установленного пути восстановления**; единственный найденный механизм — BOOT-fallback по ошибке загрузки, его достаточность не доказана. Это статическая оценка, не эксперимент.

## 6. Расхождения/уточнения

1. Диапазон `0x47240–0x47460` из задания неверен: BAD-строки в `0x4763c–0x476a8`; `PARTITION ERR`/`FIRM UP ERR` — в `0x20a10/0x20a24` (другой экран).
2. `PARTITION ERR`/`FIRM UP ERR` — экран **ошибки апдейтера**; вызов апдейтера `0x208ac→0x10fe50`; ошибки `-4` → PARTITION ERR, иначе FIRM UP ERR.
3. `BAD FIRMWARE` и др. — версионно-диагностический экран main app (`0x471e4`), не boot.
4. BOOT-fallback — только при ошибке загрузки; флага/проверки содержимого нет (task-56).
5. REA-слой в этой среде для raw IPL недоступен (EPERM/provider_unavailable) — все выводы fallback-методом, помечено.

## 7. Критика собственного вывода

1. `[Статически]` Принадлежность строк к main app доказана ADR-xref + UI-вызовами (`0xc1424`, `0x3fd808`), но полный путь вызова экранов (из какого меню) не трассирован.
2. `[ГИПОТЕЗА]` PTBL-поля интерпретированы как `{type, flags, ?, load, offset, size}`; уникальность типов и единственность FIRM от интерпретации не зависят.
3. `[ГИПОТЕЗА]` «Запись поверх» — из отсутствия staging/commit/второго слота и структуры PTBL, а не из байтов NAND-драйвера; полная трассировка erase/program не сделана.
4. `[Статически]` «Флага нет» — по строкам/токенам/коду; скрытый флаг в data-разделе, читаемый драйвером, не исключён.
5. `[Статически]` Вывод HIGH RISK — оценка отсутствия защиты; он не заменяет эксперимента и не доказывает, что запись обязательно идёт поверх.
6. `[Проверено на камере: нет]` Живых проверок не было.

## 8. Evidence

[rea-recovery-x-second-pass.json](../evidence/rea-recovery-x-second-pass.json): исправленная карта строк и ADR-xrefs, boot-байты (`0x2300283c`, `0x23003834`, `0x23000164`), PTBL 13×24 + FIRM единственный, updater order (`0x10ff8c`→`0x110054`→`0x10fdc0`), отсутствие флага, risk, positive controls, границы.

Команды:
```sh
arm-none-eabi-objdump -D --start-address=0x206c0 --stop-address=0x20920 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x473e0 --stop-address=0x47410 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x10ff70 --stop-address=0x110108 /tmp/m1elf/text.elf
python3 -c "d=open('../agent-tasks/work/unpack_original/firmware.bin.3.PTBL','rb').read(); import struct; print(struct.unpack('<III',d[:12]))"
```
