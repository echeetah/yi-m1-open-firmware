# REA MAIN WRITE PATH, проход 1: после SUM32 — PTBL-коммит, слот FIRM и аппаратные анкоры

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-57`), проход 1.
Входы — только чтение `derived/trusted/{text,rodata}.decompressed` и контейнер 3.2-int (SHA-256 сверены).
Evidence: [`evidence/rea-main-write-first-pass.json`](../evidence/rea-main-write-first-pass.json), генератор [`evidence/rea-main-write-first-pass.py`](../evidence/rea-main-write-first-pass.py) — **9 проверок, 0 расхождений, exit 0**.
База: [UPDATER_EXECUTION_RU.md](UPDATER_EXECUTION_RU.md), [P1_FIRST_NAND_OPERATION_RU.md](P1_FIRST_NAND_OPERATION_RU.md), [UPDATER_PTBL_FORMATS_BOOTROM_RU.md](UPDATER_PTBL_FORMATS_BOOTROM_RU.md).
Камера/прибор недоступны: всё `[Статически]`; runtime — `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

---

## 0. Итог прохода 1

`[Статически]` **Wrapper `0x10fe50` сам main в NAND не пишет.** После успешного SUM32 (`0x10ff8c: bl 0x10f940`) он:
1. проверяет состояние (`0x110008: bl 0x10f838`, должно быть 1);
2. проходит `0x110060: bl 0x110484`, `0x11006c: bl 0x10f8e8`;
3. **коммитит PTBL/метаданные** через `0x10f630` (`0x1100c8`), с кодами `0x2083` (сравнение resident PTBL) и `0x2082` (запись PTBL);
4. не вызывает ни один NAND-примитив: в окне `0x10fe50–0x110108` нет `BL` на `0x9c00` (низкоуровневый NAND), `0x8360` (блочная запись), `0x6948` (erase/program), `0x6bc4` (retry), `0x235c24` (PTBL-write).

`[Статически]` **Слот main один.** PTBL 13 записей, id `0x10000012` (FIRM) встречается ровно один раз: start `0x10200` units = `0x2040000`, count `0x23600` units = `0x46C0000` (70.75 MiB). Второй FIRM-записи, staging-раздела или пары A/B в PTBL нет; первые `0x200` units (256 KiB) — служебная boot-область (IPL/PART_TBL), не резерв main.

`[Статически]` **Контейнер не описывает второй слот:** заголовок main — `LENGTH=7370752 …` **без `OFFSET=`**, т.е. цель фиксирована началом раздела FIRM. У ND1 `OFFSET=23068672` (`0x1600000`) есть; у IPL/PTBL — нет.

`[Статически]` Аппаратные анкоры (не путь): erase `0x69f8 mov r1,#0x60` → `0x6a04 strh r1,[r4,#0x10]` (MMIO `0x21801010`) и `0x6a10 mov r1,#0xd0` → `0x6a18 strh r1,[r4,#0x18]` (`0x21801018`); program `0x6abc mov r1,#0x80` → `0x6ac4 strh r1,[r4,#0x10]`, `0x6ad4 mov r1,#0x10` → `0x6adc strh r1,[r4,#0x1a]`. Путь от wrapper к первому erase/program именно **main** в этом проходе не локализован.

`[Статически]` Recovery-строки `BAD FIRMWARE` (`0x4763c`) и `BAD NANDDATA` (`0x47670`) находятся в main `.text` (UI/updater), в IPL-бинарнике их нет. Значит, по этим строкам нельзя показать boot-time recovery из IPL.

---

## 1. Что делает wrapper после SUM

`[Статически]` Ключевые инструкции `0x10fe50`:

```text
10ff84  add r1,sp,#0x70 ; add r0,sp,#0x18
10ff8c  bl 0x10f940          ; SUM32 verifier
10ff90  cmp r0,#0 ; bne 0x10fff4 (error)
110008  bl 0x10f838          ; state == 1 ?
110060  bl 0x110484          ; loop/iterator helper
11006c  bl 0x10f8e8          ; result/state finalize
110080  bl 126984
1100c8  bl 10f630            ; PTBL/metadata commit (env: 0x10fbbc=0x2083, 0x10fbc0=0x2082)
1100d4/1100f4: error/return paths
```

`[Статически]` `0x10f630` вызывает `0x311758`, `0x311e58`, `0x11b9d8`, `0x3122a4`, `0x10f458` — это слой метаданных/PTBL, не запись тела. `0x110490` принимает код `0x2083`/`0x2082` и отправляет его в device-слой; `0x2082` — «записать PTBL» (ранее установлено), `0x2083` — «сравнить resident PTBL».

`[Статически]` Positive control: в том же окне есть вызовы `0x10f940`, `0x10f838`, `0x10f630` — метод видит `BL` и правильно восстанавливает цели; отсутствие NAND-целей не артефакт сканера.

## 2. Слот main и контейнер

`[Статически]` PTBL (4 KiB, `@PEI`, 13×24): единственный `0x10000012` — FIRM, start `0x10200` (`0x2040000`), count `0x23600` (`0x46C0000` = 70.75 MiB). Дубликата нет; разделов «FIRM2»/staging в таблице нет.
`[Статически]` Заголовки контейнера: main — `LENGTH=7370752 C59Y1 VER=M1INT DVR=Ver1.42 SUM=937595081 ND1 IPL PTBL` (без OFFSET); ND1 — `… OFFSET=23068672`; IPL/PTBL — без OFFSET. Main всегда пишется в начало FIRM, если writer использует partition start.

`[ГИПОТЕЗА]` Следовательно, любая запись main в штатном обновлении — **in-place поверх старого FIRM-образа**: второго адреса/слота в PTBL и контейнере нет. Если writer стирает блок FIRM до полной записи и проверки нового образа, то при обрыве питания старая main теряется.

## 3. Где искать первую erase/program main (граница прохода)

`[Статически]` В wrapper пути к NAND нет. Кандидаты-примитивы и их прямые callers (для прохода 2): `0x6948` ← `0x6c44, 0x8014, 0xceac`; `0x6bc4` ← `0x6dbc, 0x7230, 0x82ac, 0x8660, 0xaa50, 0xc1a4, 0xc528`; `0x8360` ← `0x8b38, 0x9608, 0x9bc8, 0x9f7c, 0xa620, 0xb038, 0xbf60, 0xc2c4`; `0x9c00` ← `0xa81c, 0xa838, 0xaf48, 0xb6d4, 0x235910, 0x235c24, 0x235c84`. Это железные якоря, но достижимость от wrapper для main не доказана.

## 4. Критика собственного вывода

1. `[Статически]` «Wrapper не пишет main» — bounded по прямым `BL` в окне; косвенные вызовы через device-команды (`0x2082/0x2083` и др.) не исключены.
2. `[Статически]` Один слот FIRM в PTBL и отсутствие OFFSET у main — сильный структурный аргумент за in-place, но writer может писать в FIRM не с начала (например, с внутренним заголовком) — это не меняет отсутствие второго слота.
3. `[Статически]` Recovery-строки в main не доказывают отсутствия recovery в BootROM/IPL; IPL проверен отдельно (структурные проверки), BootROM недоступен.
4. `[ГИПОТЕЗА]` Первый erase/program main может быть в device/storage task (команды `0x2082` и др.) — не локализован.
5. `[Проверено на камере: нет]` Ничего не проверялось.

## 5. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-main-write-first-pass.py   # 9 checks, 0 fails, exit 0
arm-none-eabi-objdump -D --start-address=0x10fe50 --stop-address=0x110108 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x69f8  --stop-address=0x6ae0  /tmp/m1elf/text.elf
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
