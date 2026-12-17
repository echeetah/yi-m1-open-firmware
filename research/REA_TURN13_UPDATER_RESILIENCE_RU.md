# REA-проход (turn 13): устойчивость механизма обновления прошивки YI M1 — резерв/откат main

Дата: 2026-10-25, Europe/Belgrade. Роль: Lead второго независимого агента (turn 13).
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed` (SHA-256: `.text d4473ea2…df65`, `.rodata 128e19ea…7fea`, `.data 0938ef22…71a4`), IPL/контейнер/PTBL — чтение; образ не патчился, камера/прибор не использовались, на камеру ничего не отправлялось, патчи не предлагались.
Все выводы `[Статически]`; `[Проверено на камере: нет]`. Не дублировались ранее закрытые вопросы (SUM32 `0x10f940`, IPL-проверки, PTBL-формат) — использовались как база.

Отчёты: [REA_MAIN_WRITE_PATH_FIRST_PASS_RU.md](REA_MAIN_WRITE_PATH_FIRST_PASS_RU.md) + [SECOND_PASS](REA_MAIN_WRITE_PATH_SECOND_PASS_RU.md); кросс-проверка [REA_MAIN_WRITE_PATH_CROSSCHECK_FIRST_PASS_RU.md](REA_MAIN_WRITE_PATH_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_MAIN_WRITE_PATH_CROSSCHECK_SECOND_PASS_RU.md); [REA_MAIN_BACKUP_SLOT_FIRST_PASS_RU.md](REA_MAIN_BACKUP_SLOT_FIRST_PASS_RU.md) + [SECOND_PASS](REA_MAIN_BACKUP_SLOT_SECOND_PASS_RU.md); кросс-проверка [REA_MAIN_BACKUP_SLOT_CROSSCHECK_FIRST_PASS_RU.md](REA_MAIN_BACKUP_SLOT_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_MAIN_BACKUP_SLOT_CROSSCHECK_SECOND_PASS_RU.md); [REA_UPDATE_RECOVERY_FIRST_PASS_RU.md](REA_UPDATE_RECOVERY_FIRST_PASS_RU.md) + [SECOND_PASS](REA_UPDATE_RECOVERY_SECOND_PASS_RU.md); кросс-проверка [REA_UPDATE_RECOVERY_CROSSCHECK_FIRST_PASS_RU.md](REA_UPDATE_RECOVERY_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_UPDATE_RECOVERY_CROSSCHECK_SECOND_PASS_RU.md).

---

## 0. Итог прямым текстом (как просил владелец)

**HIGH RISK: неудачный live-тест области main = безвозвратная потеря основной прошивки; установленного пути восстановления не найдено.**
`[Статически]` В сохранённых образах: **один слот FIRM**, один main-body **без `OFFSET=`** (фиксированная цель), **нет A/B-слота, staging-области, флага активного слота или commit-переключения**, PTBL коммитится до/около тела, повторной проверки main после записи нет, а IPL не проверяет содержимое main и прыгает в `[params+0x24]` даже при битой, но формально «загружаемой» секции. SUM32 (`0x10f940`) проверяется **до** записи и не защищает от обрыва питания в середине записи. Единственная найденная защита — BOOT-fallback по *ошибке загрузки* FIRM; её достаточность не доказана.

## 1. Путь записи main: от SUM32 до первой NAND-операции

`[Статически]` Wrapper `0x10fe50`: успешный `bl 0x10f940` в `0x10ff8c`, проверка `0x10ff90–94`, затем `0x10f838` (сравнение/обновление PTBL) и route-dispatcher `0x10f6a8`:
- тип 1 (main): gates `0x2ea6c/0x2ea84/0x2ea90` (selector `0x0a`) → `0x235a68–0x94` `bl 0xbeec` с `r0 = physical start (remap)`, `r1 = units`, `r2 = RAM src`;
- тип 5: условная PTBL-запись (`0x2082 → 0x235c24 bl 0x9c00`).
**В самом wrapper (`0x10fe50–0x110108`) нет `BL` на NAND-примитивы** `0x9c00/0x8360/0x6948/0x6bc4/0x235c24` — тело main пишет device/storage-слой (bounded-negative, positive control: NAND-команды найдены в драйвере).

**Callers wrapper (5, проверено по байтам):** `0x208ac` (r0=0, UI-цикл → `0xf848` reboot), `0xcab1c` (0 → `0x5593c`), `0x114338` (0 → `0x312454`), `0x10be6c` (1 → ошибка/возврат), `0x1268cc` (3 → `0x1261a4` + reboot). Ни у одного нет цикла «main → erase/program» — это оркестрация/верификация/finalize.

**NAND-анкоры (не «путь», а найденные примитивы):** база `0x21801000`.
- erase: `0x6948` (`0x69f8/0x6a04`: `0x60→+0x10`; `0x6a10/0x6a18`: `0xd0→+0x18`), `0x6c5c` (`0x6cbc/0x6ccc`, `0x6cf4/0x6cfc`);
- program: `0xb6e0` (`0xb7a4/0xb7b0`: `0x80`), `0xbcb8` (`0xbe18`: `0x80`), плюс `0x714c/0x8184/0x8848/0xc48c`;
- в `0xbeec` программа (`0xb6e0/0xbcb8`) стоит по коду **раньше** достижимых erase-вызовов (`0xc1a4 bl 0x6bc4→0x6c44 bl 0x6948` — error/retry; `0xc1e4 bl 0x6c5c` — после успешной программы при `fp!=0xffff`). Полноразмерного «стереть весь старый main до записи» в префиксе нет ⇒ `[ГИПОТЕЗА]` **in-place, блочный erase в низком драйвере**.

**Commit-точка:** resident PTBL (`c1574840`) обновляется после I/O условной PTBL-записи (`0x10f7a8 → 0x235c24 bl 0x9c00`; копия `0x30c` байт `0x235c30–3c`) — т.е. **PTBL может коммититься до тела**; после записи main **повторной проверки/коммита нет** (второго вызова `0x10f940` после `0xbeec` не найдено).

`[ГРАНИЦА]` Первая реальная erase/program **именно для main** не локализована до MMIO: выбор зависит от runtime remap/BBT (`fp` из `0xd4f8`-базы), controller-state (`[r4+1]`, `[r4+0x928]`, `[r4+0x94c]`) и resident PTBL `c1574840` (в образе отсутствует).

## 2. Резерв/второй слот main: НЕТ

`[Статически]` PTBL (file `0xB28A00`, 4096 Б, `@PEI`, version 1, count 13, записи 24 Б; SUM тела собственный подсчёт = 5181 = объявленный) содержит **ровно одну FIRM**: idx 12, `id=0x10000012`, flags `0/1`, `ram_address=0`, `start_unit=0x10200` (byte `0x2040000`), `unit_count=0x23600` (`0x46C0000` = **70.75 MiB**), диапазон `0x2040000–0x6700000`. Все 13 id уникальны; дубля FIRM нет.
- **Поля записи:** 6 слов `{id, flags_a, flags_b, ram_address, start_unit, unit_count}`; полей generation/sequence/active/commit **нет**. `flags_b` использует IPL-lookup `0x23004194` (класс загрузки, проходы 2 затем 1; FIRM/BOOT отбрасываются литералами `0x230042a4/0x230042b8`); `flags_a` — только в компараторе `0x234b48` (identity таблицы) без выбора.
- **Перестановка записей** `0x2089 → 0x234b88` меняет местами id (`0x234c20/0x234c30`) и `flags_b` (`0x234c34–40`), требует оба id в resident PTBL и пишет PTBL через `0x9c00` selector `0x30`. Это **не A/B-слот** (копий не создаёт; второго FIRM нет; producer команды не найден) — потенциальный «swap» для других разделов.
- **FIRM2** (`id 0x10000110`) есть только как имя в IPL-таблице имён (raw `0x11228`, name_ptr `0x2300cf88`); в PTBL записи нет, в trusted-секциях строки нет, кодовых сравнений id нет ⇒ функционально не используется.
- **Контейнер:** main-оболочка `LENGTH=7370752 …` **без `OFFSET=`** (единственная цель — начало FIRM); ND1 отдельный (`OFFSET=0x1600000`); main-body `0..0x707800` (7 370 752 Б), 256 Б padding, далее ND1. Дубля main-body нет.
- **Арифметика места:** FIRM 70.75 MiB, main-body 7.03 MiB ⇒ slack ~63.4 MiB; хвост NAND после PTBL 25 MiB. Второй **body** физически поместился бы, но ни PTBL-записи, ни OFFSET, ни указателя, ни кода для второй копии нет (аргумент «2×70.75>128 MiB» относится к разделам, не к копиям тела).
- **Дубли других разделов:** в PTBL есть группы с одинаковыми группами id 1,2,3 при `sub=1` (NAND `0x6600/0x7600/0x8600`) и `sub=2` (`0xe600/0xee00/0xf600`, RAM `c2a00000/c2b00000/c2c00000`), плюс id `0x11/0x12/0x13` (`dffa0000/dffe0000`, NAND `0x10000/0x10200/0xfe00`) ⇒ **кандидат на две копии/банка для data-разделов**, но кода переключения банка/staging-флага не найдено; к main это не относится.

## 3. Прерывание апдейта и проверка при следующей загрузке

`[Статически]` IPL pre-blx (`0x23000140–0x230001f4`): ASIC-id `0x23003834` → загрузка LoadData-секции `0x23003ff8`; **при ошибке загрузки** и типе `0x10000012` (main) — печать `"Instead, I'll load BOOT for you."` (`0x2300cb24`) и повтор с `0x10000010` (BOOT); затем `0x23002740` — поиск 24-байтной PTBL-записи; при неудаче `"Invalid Firmware?"` (`0x2300cb48`) + exit code 6 **без прыжка**; затем `.ver_table`/`.media_init_data` и `blx r8`, где `r8=[params+0x24]`.
Проверки IPL — **только структурные**: PEI-магия `[ip]==0x49455040` и `[ip+8]<=32` (`0x2300283c`, это заголовок PTBL/PEI, **не содержимое main**), таблица 17 id (`0x2300d1d0`), `Load Disable` (`0x230040d8`), релокации (`0x2300399c`). **SUM32/CRC/подписи содержимого main в IPL нет.**

**Флаг «update in progress»:** `[Статически]` в покрытом коде нет ни чтения NVRAM-состояния апдейта, ни writer'а такого флага; IPL его не читает; единственный похожий механизм — per-entry `Load Disable` в PTBL. Состояние апдейта живёт в RAM (`0xc151388c`, `0xc1401074+0xb4`) и не переживает сброс.

**Строки BAD/PARTITION ERR — происхождение:** `BAD FIRMWARE` `0x4763c`, `BAD NANDDATA` `0x47670`, `BAD TEBURE/FONTDATA/EXTRA`, `ERROR LOAD DATA`, `NO NAND DATA` — `0x4763c–0x476a8`, все ADR-ссылки из **одной функции `0x471e4`** (экран апдейтера в main `.text`; вызывающие `0xcaa68`, `0x1269d0`). `PARTITION ERR` `0x20a10`, `FIRM UP ERR` `0x20a24`, `FIRMWARE UPDATE` `0x20a38`, `Please DO NOT turn off camera/remove SD card` — другой main-side экран (~`0x206xx`, ADR-refs `0x20844/0x20850/0x20864/0x2087c/0x20894`), там же вызов апдейтера `0x208ac→0x10fe50`; при ошибке `-4` → PARTITION ERR, иначе FIRM UP ERR, затем `b .` (экран ошибки). **Оба экрана — main app UI, не boot/recovery; в IPL-payload этих строк нет (0 вхождений).** ⇒ при битом main они не появятся.

## 4. Что именно защищает (точные условия)

Единственная найденная защита: **BOOT-fallback по ошибке загрузки FIRM** — `[Статически]` если `0x23003ff8` вернул ошибку при загрузке секции main, IPL печатает `"Instead, I'll load BOOT for you."` и повторяет загрузку с типом BOOT (`0x23000164`).
**Условие срабатывания:** ошибка загрузки/структуры секции (PTBL/LoadData/magic), **но не** «частично записанный, формально читаемый» main: IPL не проверяет содержимое и прыгает в `[params+0x24]`. Достаточность BOOT для восстановления FIRM статикой **не доказана** (BOOT ~1 КБ, логика не трассирована; BOOT-раздел вне `firmware.bin`).

## 5. Итоговая оценка риска (прямым текстом)

**HIGH RISK: неудачный live-тест области main = безвозвратная потеря основной прошивки; установленного пути восстановления не найдено.**
Обоснование: (1) один слот FIRM, main без OFFSET, A/B/staging/commit-флага нет; (2) PTBL коммитится до/около тела, повторной проверки main после записи нет; (3) SUM32 до записи не покрывает обрыв питания в середине записи; (4) IPL не проверяет содержимое main; (5) BAD-экраны — только пока main работает; (6) BOOT-fallback срабатывает только по ошибке загрузки, его восстановительная способность не доказана. `[ГРАНИЦА]`: полная erase→program последовательность main до MMIO не доведена (зависит от runtime remap/BBT/resident PTBL); BootROM (маск-ROM) статически недоступен — проверки внутри него не наблюдаемы; runtime-PTBL в NAND может отличаться от файловой.

## 6. Критика собственного вывода

1. «In-place» — структурный вывод (один слот, нет staging/commit) + порядок program-кода раньше erase в `0xbeec`; до MMIO-последовательности для main не доведено — `[ГИПОТЕЗА]` в части порядка erase/program.
2. «Резерва нет» — по файловой PTBL и trusted-секциям; runtime-PTBL в NAND и скрытая копия внутри 70.75-MiB FIRM не исключены (bounded-negative, не абсолютное отрицание).
3. «BOOT-fallback не достаточен» — по отсутствию проверки содержимого main и незнанию логики BOOT; BOOT-образ вне `firmware.bin` не анализировался.
4. REA-слой в этой среде не даёт код-анализ (провайдеры недоступны, objdump EPERM) — код-уровень выполнен Capstone/objdump; независимость метода ограничена, помечено в отчётах направления B (прошлый turn).
5. Всё `[Статически]`, `[Проверено на камере: нет]`; на камеру ничего не отправлялось; `derived/trusted/*` не изменялись, патчи не предлагались.
