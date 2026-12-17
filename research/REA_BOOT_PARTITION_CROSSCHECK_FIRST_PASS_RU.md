# REA-проход 1: BOOT-раздел — PTBL, контейнер, загрузка и архитектура (task-69)

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент (`uart-debug-auditor`), team task `task-69` — кросс-проверка D к `task-65/66` (их отчёты не открывались). Read-only, офлайн. **[Проверено на камере: нет.]**

Входы: `../agent-tasks/work/unpack_original/firmware.bin` (11 704 832 Б), `firmware.bin.0` (main body, 7 370 752 Б), `firmware.bin.3.PTBL` (4096 Б), `firmware.bin.1.ND1`, `firmware.bin.2.IPL`, `evidence/rea/ipl-main-payload.bin` (VMA `0x23000000`), `derived/trusted/{text,rodata,data}.decompressed`. Метод: `arm-none-eabi-objdump` 2.46.1, Capstone 5.0.7, собственный linked-list парсер `.secinfo`.

Evidence: [rea-boot-x-first-pass.json](../evidence/rea-boot-x-first-pass.json).

## 1. (a) PTBL-запись BOOT

`[Статически]` PTBL: `@PEI` (`0x49455040`), version 1, count 13, записи по 24 Б с offset `0x0c`, поля `{partition_id, flags_a, flags_b, ram_address, start_unit, unit_count}` (документированный формат; ниже unit проверен независимо).

Запись id `0x10000010` (**BOOT**, idx 0, raw `0C..24`):

```
10 00 00 10 | 00 00 00 00 | 01 00 00 00 | 00 00 00 00 | 00 02 00 00 | 00 04 00 00
partition_id  flags_a=0    flags_b=1    ram_address=0  start_unit=0x200  unit_count=0x400
```

`[Статически]` **Диапазон:** `[0x200, 0x600)` units × 512 Б = **`[0x40000, 0xC0000)`, ровно 512 КиБ (`0x80000`)**. `ram_address=0` (образ грузится/исполняется по адресу 0). Следующая запись USER начинается с `0x600` (`0xC0000`) — стыковка без зазора.

`[Статически]` **Unit=512** подтверждён независимо 7 парами PTBL↔`.secinfo` (см. проход 2): например USER `unit_count=0x1000×512=0x200000` = длина `.user_data`; CAMADJ `0x200×512=0x40000` = длина `.camadj`.

`[Статически]` **Positive control (FIRM, тот же метод):** id `0x10000012`, idx 12, raw `{0x10000012,0,1,0,0x10200,0x23600}` → диапазон `[0x2040000,0x6700000)` = `0x46C0000` = **70.75 МиБ**; ровно одна запись, предыдущая (CAMADJ) кончается на `0x10200`, т.е. стыковка.

## 2. (b) Поиск BOOT-кода в контейнере

`[Статически]` Контейнер `firmware.bin` полностью разложен на 8 регионов (сумма = размер файла `0xB29A00`):

| регион | offset | размер |
|---|---|---|
| main envelope header | `0x0` | `0x100` |
| main body (FIRM image + `.secinfo`) | `0x100` | `0x707800` |
| ND1 envelope header | `0x707900` | `0x700` |
| ND1 body | `0x708000` | `0x400800` |
| IPL envelope header | `0xB08800` | `0x100` |
| IPL body (`vectors` + payload @+0x4000) | `0xB08900` | `0x20000` |
| PTBL envelope header | `0xB28900` | `0x100` |
| PTBL body (`@PEI`) | `0xB28A00` | `0x1000` |

`[Статически]` (заданные в постановке `0x707900/0xB08800/0xB28900` — это offsets **envelope-заголовков**; тела начинаются на `0x100/0x700/0x100` позже).

`[Статически]` `.secinfo` (main body+`0x1000`, файл `0x1100`): **55 связанных записей** (linked list, 6×u32 header + имя): от `.dtcm` (`addr 0x28000000`, len 0) до `.ovltext_LIB` (terminal). Полный список — в evidence. Проверки:

* **BOOT-секции нет**: ни одного имени с `boot`; ни одной записи с `len=0x80000`; адреса — runtime/ROM-адреса main-образа, а не NAND;
* все `.ROM.*` load-адреса (`addr-0x10000000`) лежат внутри main body: максимум `.ROM.data` `0x106EA800+0x1C841-0x10000000 = 0x707041 < 0x707800` — свободного места/потока под 512-КиБ BOOT в main body нет;
* `.secinfo` описывает **секции main image**, а не разделы NAND (поэтому BOOT там и не должен быть; его отсутствие — подтверждение, а не доказательство против NAND).

`[Статически]` Другие проверки отсутствия BOOT в доступных материалах:

* в `firmware.bin` нет секции BOOT: main-header `followingSectionIds = ND1 IPL PTBL`; updater-маршруты (`rodata 0x54c1ec`): `PTBL→10, NPROG→0, NPG→0, NDATA→1, ND1→1, NLIPI→2, NPI→2, NDAT2→3, ND2→3, IPL→5` — BOOT среди них нет;
* все `firmware.bin.*` (14 файлов, включая `.decompressed`, в `unpack_original` и `task03`): ни один не имеет размера `0x80000` (512 КиБ); main=0x707800, pieces 0x1000/0x2f9800/0x3ef000/0x1d000, ND1=0x400e00, IPL=0x20000, PTBL=0x1000;
* ND1 body не содержит `@PEI`/`@VRIE`/`PURENAND`/`BOOT`/`FIRM`/`secinfo`/векторных таблиц (0 вхождений) — это не образ BOOT;
* main app в коде не ссылается на `partition_id 0x10000010`: aligned-литералов `0x10000010` в `.text` — 0; в `.rodata/.data` такие слова есть, но это не ссылки на partition_id (сжатые/бинарные данные; текст `BOOT` в `0x21bd2` — подстрока `"[WIFI] DHCP REBOOT"`).

**Итог (b): BOOT-кода в контейнере и во всех доступных `firmware.bin.*` нет.** Это граница (NAND-дампа/BOOT-образа в материалах нет).

## 3. (c) IPL fallback: как грузится BOOT

`[Статически]` Код (`0x23000140–0x23000198`):

```
r0=ctx; bl 0x23003834        ; выбор типа по strap → r7 = BOOT(0x10000010) или FIRM(0x10000012)
r2=params; bl 0x23003ff8     ; загрузка секции типа r7
if (r0 != 0) && (r7 == 0x10000012):
    print "Instead, I'll load BOOT for you.\n" (0x2300cb24)
    r7 = 0x10000010
    bl 0x23003ff8(header, BOOT, params)   ; повторная загрузка с типом BOOT
    if (error) return error
```

`[Статически]` В `0x23003ff8` ветвление по `[parsed_section+8]` (= `flags_b` записи PTBL-формата) и типу:

* `flags_b != 0` и `type != FIRM` (т.е. BOOT): вызывается **generic BootROM callback** `[params+0x20]` с аргументами из дескриптора: `r0 = [desc+0x10] = start_unit (0x200)`, `r1 = [desc+0x14] = unit_count (0x400)`, `r2 = [desc+0xc] = ram_address (0)` — т.е. чтение BOOT-диапазона NAND `0x40000..0xC0000` в RAM по адресу `0` (байты: `0x2300411c: e5973020 … e12fff33`);
* `flags_b == 0` и `type != FIRM` → печатается `"Load Disable"` (`0x230042ac`) и загрузка не выполняется (для BOOT flags_b=1, поэтому эта ветка не наш случай).

`[Статически]` После загрузки: `0x230001d4: ldr r8,[params+0x24]; … 0x230001e4: blx r8`. Для нормального режима (mode3) `params+0x24 = 0` (literal-pool `0x230029f4..0x230029fc` — нули) ⇒ **BOOT исполняется по адресу 0 тем же `blx entry`, что и FIRM**. Отдельного привилегированного входа нет; более того, **`ram_address` у BOOT и FIRM одинаков (0)** — это взаимоисключающие образы в одной точке загрузки.

## 4. (d) Может ли BOOT «починить» FIRM — архитектурно

`[Статически]` По доступным материалам **неопределимо**: BOOT-код отсутствует (см. §2), NAND-дампа нет. Поэтому наличие у BOOT собственных **NAND program/erase** примитивов и источника образа (USB/SD/другой раздел) проверить нечем.

`[Статически]` Косвенные (архитектурные) ограничения:

* BOOT грузится и исполняется **тем же путём** (RAM 0, `blx [params+0x24]=0`), что и FIRM; никаких специальных прав/API BootROM ему не передаётся — значит «починить FIRM» он может только собственным кодом, если тот содержит NAND-драйвер и образ для восстановления;
* диапазоны **не пересекаются**: BOOT `[0x40000,0xC0000)` vs FIRM `[0x2040000,0x6700000)`; штатное обновление FIRM (если пишет только FIRM-диапазон) **не стирает BOOT** — BOOT-образ должен переживать неудачный апдейт;
* размер BOOT 512 КиБ — достаточно большой для собственного загрузчика/драйвера, но это лишь plausibility, не доказательство.

`[ГИПОТЕЗА]` Если BOOT — это recovery/loader-образ (а не минимальный trampoline), он теоретически может перезаписать FIRM; но это требует проверки его кода, которого в материалах нет.

## 5. (e) Итог и границы

`[Статически]` (a) BOOT = PTBL idx 0, `start_unit=0x200`, `unit_count=0x400`, `flags_a=0`, `flags_b=1`, `ram_address=0`, диапазон `[0x40000,0xC0000)`, 512 КиБ; (b) BOOT-кода в контейнере/`.secinfo` (55 записей)/всех `firmware.bin.*`/ND1 нет; (c) fallback грузит BOOT через `0x23003ff8` generic-ветку в RAM 0 и исполняет тем же `blx entry`=0; (d) может ли BOOT починить FIRM — **статикой не установить** (код BOOT и NAND-дамп отсутствуют); архитектурно BOOT не имеет специальных прав, но и не пересекается с FIRM по диапазону.

**Границы:** нет BOOT-образа и NAND-дампа; BootROM отсутствует; PTBL не кодирует физическую страницу NAND (unit=512 — вывод из 7 совпадений `.secinfo`/PTBL). Всё статика, `[Проверено на камере: нет]`.

## 6. Критика собственного вывода

1. `[Статически]` «BOOT отсутствует в материалах» доказано для `firmware.bin`/`.secinfo`/всех `firmware.bin.*`/ND1; для реальной NAND камеры это не доказано (дампа нет).
2. `[ГИПОТЕЗА]` «BOOT может/не может починить FIRM» — вывод только по пути загрузки и диапазонам; код BOOT недоступен, поэтому вопрос остаётся открытым, а не «нет».
3. `[ГИПОТЕЗА]` Сопоставление `[parsed_section+8]` с `flags_b` PTBL-записи основано на совпадении формата дескрипторов (24 Б) и значений; отдельно не проверялось на runtime.
4. `[Статически]` `.secinfo`-парсер реализован по документированному linked-list профилю; 55 записей, монотонность next, ASCII-имена и trailer-слово проверены (проход 2), но это не аппаратная трасса.
5. `[Проверено на камере: нет]` Живых проверок не было.

## 7. Evidence

[rea-boot-x-first-pass.json](../evidence/rea-boot-x-first-pass.json): PTBL BOOT/FIRM raw+диапазоны, регионы контейнера, 55 записей `.secinfo` с addr/len/flags, inventory 14 файлов, проверки отсутствия BOOT, код fallback/loader, архитектурные выводы, границы.

Команды:
```sh
arm-none-eabi-objdump -b binary -m arm -D --adjust-vma=0x23000000 --start-address=0x23000140 --stop-address=0x230001f0 /tmp/ipl-main.bin
arm-none-eabi-objdump -b binary -m arm -D --adjust-vma=0x23000000 --start-address=0x23004090 --stop-address=0x23004140 /tmp/ipl-main.bin
python3 -c "d=open('../agent-tasks/work/unpack_original/firmware.bin.3.PTBL','rb').read(); import struct; print([hex(x) for x in struct.unpack('<IIIIII', d[0x0c:0x24])])"
```
