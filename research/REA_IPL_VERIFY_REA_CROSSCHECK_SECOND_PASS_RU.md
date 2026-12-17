# REA-проход 2: IPL и main — побайтовая верификация отрицания, границы REA (task-56)

Дата: 2026-10-25, Europe/Belgrade. Второй проход `task-56` (кросс-проверка B; отчёты task-53/task-55 не открывались). Продолжение [прохода 1](REA_IPL_VERIFY_REA_CROSSCHECK_FIRST_PASS_RU.md). Read-only, офлайн. **[Проверено на камере: нет.]**

Evidence: [rea-ipl-rea-x-second-pass.json](../evidence/rea-ipl-rea-x-second-pass.json); проход 1: [rea-ipl-rea-x-first-pass.json](../evidence/rea-ipl-rea-x-first-pass.json).

## 1. REA-слой: сводка точных результатов (а)

`[Статически]` Все команды выполнены; ответы (полные коды/сообщения — в evidence `rea_verification.commands`):

| команда | результат |
|---|---|
| `rea doctor` | `healthy=false`; ghidra `not_configured`, hopper `executable_missing`, ida `not_configured` |
| `inspect-artifact IPL` | `target_unavailable` / «unsupported binary format» (`file_format_rejected`) |
| `inspect-artifact /tmp/ipl-main.elf` (контроль) | **OK**, `format=elf`, sha `0b5bbd25…` — REA-слой рабочий для ELF |
| `extract-firmware IPL` (весь и `--offset/--length`) | `capability_unavailable` — нужен Linux + `REA_UNBLOB_COMMAND` (unblob) |
| `address-to-file-offset IPL 0x23000408 --target-format raw-binary …` | `provider_unavailable` (ghidra not_configured; hopper executable_missing + raw-binary unsupported; ida not_configured + raw-binary unsupported) |
| `evidence-export <outside json>` | `evidence_integrity_mismatch` (валидирует только канонический REA-bundle) |
| `inspect-with-objdump IPL file_headers` | `access_denied`, `system_code=EPERM`, `boundary=filesystem-read`, `path=objdump` (и на ELF-контроле тоже — среда) |
| `search-bytes` / `function` / `decompile` / `xrefs` (raw-binary arm) | `provider_unavailable` (те же rejections) |

`[Статически]` Вывод: **REA как независимый анализатор IPL в этой среде недоступна**; единственный полученный REA-результат — identity ELF-обёртки. Все содержательные выводы ниже — fallback `objdump`/Capstone, помечены.

## 2. Positive controls (c) — независимо подтверждено

`[Статически]` Identity IPL: raw `131072` Б, SHA-256 `3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4`; payload raw offset `0x4000`, 114688 Б, SHA-256 `3db167df1311dbd3b325a516588499100fe8ed111ad3d6162aae904648d8d3fb`, VMA `0x23000000`; первые строки payload — баннер `@VRIEV9XES1.0 / PURENAND / 1 / 8t / DEBUG_BUILD / [Feb 10 2016][10:30:54]`.

`[Статически]` Entry `0x23000408`: байты `f0 40 2d e9 62 df 4d e2` = `push {r4,r5,r6,lr}; sub sp,sp,#0x188` — валидное начало функции; из неё достижимы `0x2300027c` (init), `0x23000398` (печать), `0x2300283c` (валидация заголовка), `0x230000cc` (загрузка/переход). `[0x23000590] = 0x2300f700` — BootROM-структура/заголовок.

`[Статически]` Getters: `0x23000c70`: `e1a0c000; e59c1008; e1a00001; e12fff1e` = return `[r0+8]`; `0x23000c80` — `[r0+0xc]`; `0x23000c90` — `[r0+0x10]` (байты в evidence). Вызываются в boot path — positive control, что fallback-дизассемблер видит реальные функции.

`[Статически]` Magic-контроль: `0x2300283c`: `ldr r1,[ip]; ldr r2,=0x49455040; cmp; ...; ldr r1,[ip,#8]; cmp r1,#0x20; ...` — `[hdr] == "@PEI"`; positive control: файл `firmware.bin.3.PTBL` действительно начинается байтами `40 50 45 49` (`@PEI`).

`[Статически]` Positive control метода поиска контрольных сумм: тот же Capstone loop-scan, применённый к окну main `.text 0x10f900–0x10fb00`, **находит ровно один** кандидат — известный SUM32-цикл `0x10fa00–0x10fa0c`: `subs fp,fp,#1; ldrbhs r3,[r0],#1; addhs sl,r3,sl; bhs` и затем `0x10fa14: cmp sl,[sp,#4]`. То есть метод «видит» аддитивную проверку, когда она есть.

`[Статически]` Семантика update-заголовка подтверждена вычислением: контейнер `firmware.bin` начинается строкой `LENGTH=7370752 C59Y1 VER=M1INT DVR=Ver1.42 SUM=937595081 ND1 IPL PTBL`; `LENGTH` совпадает с размером `firmware.bin.0` (7370752 Б), а `sum32` всех байт `firmware.bin.0` = `0x37E290C9` = **937595081** — точное совпадение. Значит `SUM=` — аддитивная сумма main-пейлоада, и её проверяет updater в main app (строки `LENGTH=`/`SUM=` в `.rodata 0x54c1e4…`, цикл `0x10fa00`). **В IPL-payload этих строк нет.**

## 3. Отрицание по IPL: чем именно проверено (b)

`[Статически]` (1) **Строковый скан**: 363 printable-строки ≥4 символов в payload; case-insensitive поиск токенов `sum, crc, sha, md5, hash, sign, verif, checksum, length, dvr, signature, auth, hmac, rsa, ecdsa` → **0 вхождений**. Positive control: `loading [`, `bytes in`, `Instead, I'll load BOOT`, `Invalid Firmware?`, `Decode Error!`, `Dram Clock`, `HCLKSEL` — находятся.

`[Статически]` (2) **Константы**: в payload нет `0xEDB88320`, `0x82F63B78`, `0x04C11DB7`, `0xA001`, `0x1021`, SHA-1/SHA-256 init, MD5 init и нет CRC-таблицы (первая пара `0,0x77073096` отсутствует) — 0 вхождений.

`[Статически]` (3) **Loop-scan**: в коде IPL 17 кандидатов «назад-ветка + ldr + add/adc/eor-аккумулятор + cmp после»; все классифицированы: strcmp/сравнение имён (`0x23000660`, `0x23001a54`), копирование/byteswap (`0x23000e40`), lookup ASIC-id (`0x2300175c`), поиск секции (`0x23002768`, `0x230041c0`), init таймера (`0x23002a80`), печать/преобразование чисел (`0x23002f88`, `0x2300b874`, `0x2300b9f0`, `0x2300bac0`, `0x2300bb94`, `0x2300bd08`). **Ни один не суммирует данные загружаемого образа и не сравнивает результат с полем заголовка.**

`[Статически]` (4) **Boot path разобран**: `0x23000408` → `0x2300027c`/`0x23000398`/`0x2300180c`/`0x23000c14`/`0x230048d8`/`0x230048c0` → `0x2300283c` (только magic/`[hdr+8]<=0x20`) → `0x230000cc` (`0x23004194`, `0x23003834`, `0x23003ff8`, `0x23002740`, `0x23000060`, `0x23000b84`, `blx [params+0x24]`) → `0x23003ea8`/`0x23003c48`/`0x230039c0` (загрузка через callback `[params+0x20]`). Во всех — копирование, релокация (`0x2300399c`: +0x40000000), подсчёт размера (`add r6,r6,r2` = число 512-байтных секций, затем `bytes = r4<<9`), печать, но **нет арифметики контрольной суммы над содержимым и сравнения с сохранённым SUM**.

`[Статически]` (5) `Decode Error!` (`0x2300d0f4`, ссылка `0x230042a8`) печатается в `0x23003ff8`, когда загрузка/поиск секции вернула `-1`/ошибку, — это не несовпадение контрольной суммы.

## 4. Итог (d)

`[Статически]` **В IPL нет собственной проверки main/FIRMWARE.BIN** ни по SUM32, ни по CRC/SHA/подписи: загрузчик проверяет только magic `@PEI`, поле `[hdr+8] <= 0x20`, фильтры типов секций `0x10000012`/`0x10000010`, strap/ASIC-id (`0x23003834`, регистры `0x22000308/0x2200030c`), релоцирует указатели и передаёт управление по entry из BootROM-структуры (`[params+0x24]`), читая данные через BootROM callback (`[params+0x20]`).

`[Статически]` Проверка update-контейнера (SUM32 = аддитивная сумма main-пейлоада, `LENGTH`/`SUM=`/`VER=`/`DVR=`) реализована в **main app updater** (`0x10f940`, цикл `0x10fa00`, строки в `.rodata 0x54c1e4…`), не в IPL; независимо подтверждено вычислением `sum32(firmware.bin.0)=937595081 = SUM=`.

`[Статически]` **Граница:** «нет в IPL ≠ нет в BootROM». BootROM-бинаря физически нет; callbacks `[params+0x20]` исполняет BootROM, и его внутренняя проверка (если есть) статикой IPL не наблюдаема — это надо писать прямо, не замалчивать.

## 5. Расхождения/уточнения

1. REA-ожидания «inspect-artifact/extract-firmware/address-to-file-offset/evidence-export дадут анализ» **не выполнены**: raw IPL — не artifact (`target_unavailable`), extract требует unblob/Linux (`capability_unavailable`), address-to-file-offset и все provider-команды — `provider_unavailable`, inspect-with-objdump — `EPERM`. REA дала только identity ELF-обёртки.
2. `0x23003ea8`: `add r6,r6,r2` — это **счётчик секторов** (для печати `bytes = r4<<9`), не контрольная сумма; важно не спутать при чтении дизассемблера.
3. `[hdr+8] <= 0x20` — сравнение числа; трактовка как «версия/счётчик секций» — `[ГИПОТЕЗА]`.
4. `SUM=`, `LENGTH=` и `C59Y1` — принадлежат **update-контейнеру** (`firmware.bin`) и парсеру updater'а в main app; `C59Y1` в IPL-payload встречается лишь как строка в конце (`0x2301b044`), без ссылок и без парсера.

## 6. Критика собственного вывода

1. `[Статически]` Отрицание опирается на три метода (полный string/constant scan, ручной разбор boot path, эвристический loop-scan с ручной классификацией 17 кандидатов). Метод положительно провалидирован на main: тот же loop-scan нашёл SUM32-цикл `0x10fa00`. Однако алгоритм без `add`/`cmp` (например, табличный или с умножением) теоретически мог быть пропущен — констант/таблиц CRC/SHA/MD5 в payload нет, что снижает этот риск.
2. `[Статически]` «Нет проверки в IPL» не доказывает отсутствие проверки в BootROM; BootROM недоступен, callbacks `[params+0x20]` — его код.
3. `[ГИПОТЕЗА]` Семантика `[hdr+8]` (версия/количество) и `[params+0x24]` (entry) выведена из использования; точный контракт BootROM-структуры не документирован.
4. `[Статически]` `SUM(firmware.bin.0)=937595081` доказывает семантику заголовка контейнера, но не доказывает, что main app проверяет именно это поле — это отдельно установлено в проекте; здесь использовано как **positive control метода** (сумма реально аддитивная и поле реально её содержит).
5. `[Проверено на камере: нет]` Живых проверок не было; REA-ограничения (EPERM/provider_unavailable) — свойства среды, а не прошивки.

## 7. Evidence

* [rea-ipl-rea-x-second-pass.json](../evidence/rea-ipl-rea-x-second-pass.json) — точные REA-ответы, байты entry/getters/magic-check, positive-control SUM-цикл и вычисление `sum32(firmware.bin.0)`, результаты string/constant/loop-сканов, финальный вывод и границы.
* Ключевые команды:
  ```sh
  npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 search-bytes ../agent-tasks/work/unpack_original/firmware.bin.2.IPL 4c6f6164 --target-format raw-binary --architecture arm --entry-point 0x23000000
  arm-none-eabi-objdump -b binary -m arm -D --adjust-vma=0x23000000 --start-address=0x2300283c --stop-address=0x23002884 /tmp/ipl-main.bin
  python3 -c "d=open('../agent-tasks/work/unpack_original/firmware.bin.0','rb').read(); print(hex(sum(d)&0xFFFFFFFF))"   # 0x37e290c9
  ```
