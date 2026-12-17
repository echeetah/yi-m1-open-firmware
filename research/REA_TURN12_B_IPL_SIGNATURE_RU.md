# REA-проход (turn 12, направление B): подпись/верификация апдейтера — IPL через REA

Дата: 2026-10-25, Europe/Belgrade. Роль: Lead второго независимого агента (turn 12, направление B).
Задача: ответить, есть ли у **IPL** собственная независимая проверка `main`/`FIRMWARE.BIN` перед передачей управления; метод — **REA CLI** как независимый от Python+Capstone. SUM32-верификатор main `0x0010f940` **не переделывался** (уже подтверждён ранее).
Входы — только чтение: IPL payload `evidence/rea/ipl-main-payload.bin` (114688 Б, VMA `0x23000000`), контейнер `firmware.bin*`, `derived/trusted/*` (SHA: `.text d4473ea2…df65`, `.rodata 128e19ea…7fea`, `.data 0938ef22…71a4`). Образ не патчился, камера/прибор не использовались.
`[Статически]`; `[Проверено на камере: нет]`.

Отчёты: [REA_IPL_VERIFY_REA_FIRST_PASS_RU.md](REA_IPL_VERIFY_REA_FIRST_PASS_RU.md) + [SECOND_PASS](REA_IPL_VERIFY_REA_SECOND_PASS_RU.md); независимая кросс-проверка [REA_IPL_VERIFY_REA_CROSSCHECK_FIRST_PASS_RU.md](REA_IPL_VERIFY_REA_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_IPL_VERIFY_REA_CROSSCHECK_SECOND_PASS_RU.md).

---

## B.1. Состояние REA-инструмента в этой среде (независимость метода — с оговоркой)

`[Статически/факты среды]` `rea-agents@6.5.0` работает (Node 24.12.0; запуск `npm_config_cache=/tmp/rea-npm-cache npx -y rea-agents@6.5.0 …`), но `rea doctor` → `healthy:false`: провайдеры Ghidra/Hopper/IDA/JADX отсутствуют (`ghidra not_configured`, `hopper executable_missing`, `ida not_configured`); открыты только `native-macos/rea-artifact-graph/rea-dotnet-static/sqlite`. Точные ошибки, зафиксированные двумя агентами:
- `inspect-artifact` на **сырой** IPL → `target_unavailable` «Cannot open artifact: unsupported binary format» (`file_format_rejected`); на **ELF-обёртке** тех же байт → OK (`format=elf`, `evidence_id ev_e5888041eeb0bbba…`, SHA `407cf633…`, `.data @0x23000000 size=0x1c000`).
- `inspect-with-objdump` → `access_denied`, `details.path="objdump"`, `system_code="EPERM"`, `boundary="filesystem-read"` (и на ELF-контроле тоже).
- `search-bytes`/`read-bytes`/`function`/`address-to-file-offset`/`search`/`decompile`/`xrefs` → `provider_unavailable` (кандидаты `[ghidra,hopper,ida]`).
- `inspect-firmware-regions` / `extract-firmware` → `capability_unavailable` (нужны Linux + `REA_BINWALK_COMMAND`/`REA_UNBLOB_COMMAND`).
- `evidence-export` одиночной записи → `invalid_request` / `evidence_integrity_mismatch` (принимает только канонический REA-bundle).

**Вывод о методе:** REA в этой среде даёт **identity/inventory** (SHA, размер, формат через ELF-обёртку) и фиксирует недоступность код-анализа; содержательный анализ IPL выполнен fallback-Capstone/objdump с явной пометкой. Это ограничение среды, а не вывод о коде. Positive control: REA identity подтвердила `text/rodata/data` SHA (совпали с `derived/trusted`) и IPL payload SHA (через ELF `.data`: `3db167df…`).

## B.2. Ответ: у IPL **нет** собственной проверки main/FIRMWARE.BIN

`[Статически]` В сохранённом IPL — только структурные проверки и загрузка секций, **без** суммы/CRC/хеша/подписи по содержимому main:
- **Config loader** `0x230000cc` (`f04d2de9`) → **partition lookup** `0x23004194` (`f0442de9`): поиск записи по типу/магии (`cmp r3,sl` / `cmp r3,ip` на `0x230041c0–0x230041fc`), фильтры типов секций `0x10000012/0x10000010`;
- **section loader** `0x23003ff8` (`f04c2de9`): `0x23003fac–b8` (`bl 0x23000c80; add r6,r6,r2`) накапливает **сумму длин** секций, а `0x23003fdc–f0` (`mov r2,fp; mov r0,r2; pop`) возвращает её **без сравнения** — это не верификатор;
- **transfer** `0x230039c0` (`f04d2de9`): только `tst r0,#0x30` (`0x23003a40`), возвращает 0;
- **magic @PEI** `0x2300283c`: `[hdr]==0x49455040` и `[hdr+8]<=0x20`;
- **strap/ASIC-id** `0x23003834`: регистры `0x22000308/0x2200030c`;
- **relocations** `0x2300399c`: `+0x40000000`;
- затем **`blx entry`** из BootROM-структуры (`[params+0x24]`), данные читаются BootROM-callback'ом (`[params+0x20]`).

**Доказательства отсутствия (с positive controls):**
1. В IPL-payload **363 printable-строки**; **0 вхождений** токенов `sum/crc/sha/md5/hash/sign/verify/checksum/length/dvr` (positive controls: `loading [`, `bytes in`, `Decode Error!`, `HCLKSEL` — находятся).
2. **0 вхождений литерала `0x0010f940`** (адрес SUM32-верификатора main) — IPL его **не вызывает**.
3. Loop-scan по IPL: 17 кандидатов, все — `strcmp`/копирование/lookup/печать; **ни один не суммирует данные и не сравнивает с полем заголовка**. `add r6` в `0x23003ea8` — счётчик 512-байтных секций, не checksum; `"Decode Error!"` — ошибка загрузки секции, не несовпадение суммы.
4. Константы/таблицы CRC32/CRC16/SHA1/SHA256/MD5 в IPL не найдены.

**Positive control метода:** тот же loop-scan на main `.text 0x10f900–0x10fb00` находит SUM32-цикл `0x10fa00–0x10fa0c` (`ldrbhs/addhs/bhs`) и `cmp sl,[sp+4]` (`0x10fa14`) — метод рабочий, отрицание в IPL не артефакт.
**Семантика заголовка контейнера подтверждена независимо:** `firmware.bin` начинается `LENGTH=7370752 C59Y1 VER=M1INT DVR=Ver1.42 SUM=937595081 ND1 IPL PTBL`; `LENGTH` = размер `firmware.bin.0` (7 370 752), а SUM32 всех байт `firmware.bin.0` = `0x37E290C9` = 937 595 081 — **точное совпадение**. Эти строки есть только в main/rodata `0x54c1e4…` и у updater'а, **в IPL их нет**.

## B.3. Обязательная граница

`[СТРОГАЯ ГРАНИЦА]` **«Нет проверки в IPL» ≠ «нет проверки вообще».** BootROM (маск-ROM) физически отсутствует и статически недоступен; его образ не входит в доверенные секции. Загрузка/передача управления в IPL идёт через BootROM-callback'и (`params+0x20`) и `blx entry` (`params+0x24`) — внутренняя проверка main в BootROM или аппаратном secure-boot этим анализом **не наблюдаема**. REA-слой также не смог проанализировать код (провайдеры недоступны) — код-уровень проверен fallback-Capstone/objdump.

## B.4. Что это значит для стратегии кастомной прошивки

`[Статически]` Цепочка проверок, насколько её видно в доступных образах: **main-секция проверяется SUM32-верификатором `0x10f940` (не криптография)**; IPL собственной проверки main **не имеет** — только структурные проверки (magic, типы секций, ASIC-id, релокации) и загрузка. ⇒ **если BootROM не проверяет main независимо**, модифицированный main с корректным SUM= (пересчитанным) проходит IPL и запускается. Критический неразрешённый вопрос — проверка в BootROM; без его образа статически не закрывается.

## B.5. Критика собственного вывода

1. Ключевой вывод «в IPL нет проверки» — по строкам, литералам, loop-scan и отсутствию вызова `0x10f940`; он не доказывает отсутствие **обфусцированной** проверки без строк/констант (например, сравнение с вычисленной константой) — граница метода.
2. REA не дала код-анализ (провайдеры/EPERM) — независимость метода ограничена identity/inventory; код-уровень — Capstone/objdump (помечено).
3. BootROM-граница — строгая и неустранимая статически; любые выводы «кастомная прошивка пройдёт» остаются `[ГИПОТЕЗА]` до проверки на камере/риска.
4. Проверялась сохранённая копия IPL (SHA `3513946d…`), не обязательно совпадающая с записанной в конкретную камеру; IPL stub `[0,0x4000)` — 4 идентичные копии (по REA/кросс-проверке).
5. `[Проверено на камере: нет]`; ничего не отправлялось; `derived/trusted/*` не изменялись.
