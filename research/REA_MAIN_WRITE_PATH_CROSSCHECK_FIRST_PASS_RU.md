# REA-кросс-проверка п.1, проход 1 (task-60): от SUM32 `0x10f940` к NAND — wrapper, callers, MMIO-сайты

Дата: 2026-10-25. Роль: `confirm-body-auditor` (второй независимый агент). Read-only, офлайн, статика. Задание: **независимо** проверить (a) callers wrapper `0x10fe50` и что после успеха SUM32; (b) первую erase/program для main (не PTBL): MMIO `0x21801000`, целевые NAND-адреса, DMA; (c)/(d)/(e) — проход 2.
Вход: `derived/trusted/text.decompressed` (SHA `d4473ea2…df65`, VMA `0x2000`); objdump 2.46.1 (`/tmp/m1elf/text.elf` пересобран из trusted) + Capstone 5.0.7. Контейнер `../research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin.3.PTBL` — чтение. **Прибор не подключён, NAND/USB не трогались: всё `[Статически]`; `[Проверено на камере: нет]`.**
Evidence: [`evidence/rea-main-write-x-first-pass.json`](../evidence/rea-main-write-x-first-pass.json), генератор [`evidence/rea-main-write-x-gen.py`](../evidence/rea-main-write-x-gen.py).

---

## 0. Итог прохода 1

`[Статически]` Подтверждены независимым сканом/дизассемблированием:
1. **Callers `0x10fe50` — ровно 5:** `0x208ac` (UI-цикл, `r0=0`), `0xcab1c` (`r0=0`), `0x10be6c` (`r0=1`), `0x114338` (`r0=0`), `0x1268cc` (`r0=3`); положительный контроль — совпадает с перечнем прошлых проходов.
2. **После успеха SUM32** (`0x10ff8c bl 0x10f940`, проверка `0x10ff90–94`) wrapper идёт в `0x10f838` (PTBL compare/update), затем route-dispatcher `0x10f6a8`: для типа 1 (основное тело) — gates `0x2ea6c/0x2ea84/0x2ea90`, selector `0x0a` → низкоуровневый `0x235a94: bl 0xbeec` (программа main-диапазона); для типа 5 — условная PTBL-запись (`0x2082` → `0x235c24 bl 0x9c00`).
3. **NAND-команды существуют и найдены тем же методом** (positive control): erase-хелперы `0x6948` (`0x69f8 mov r1,#0x60` → `0x6a04 strh r1,[r4,#0x10]`; `0xd0` → `0x6a18 [r4,#0x18]`) и `0x6c5c` (`0x6cbc/0x6ccc`, `0x6cf4/0x6cfc`); program-сайты `0xb6e0` (`0xb7a4/0xb7b0`, `0x80`) и `0xbcb8` (`0xbe18`, `0x80`; read-merge/program), плюс `0x714c`, `0x8184`, `0x8814`, `0xc48c`. База `0x21801000` — литералы `.text 0x6f00/0x8248/0xaf70/0xc558/0xd4f8/0x235e4c`, 17 загрузчиков.
4. **Путь main:** `0x235a68–0x64` вычисляет `r0 = physical start (после remap)`, `r1 = units`, `r2 = RAM source`, затем `0x235a94: bl 0xbeec`. В `0xbeec` программа идёт через `0xb6e0` (ветвь `fp==0xffff`) или `0xbcb8` (partial-page/read-merge), erase-хелперы достижимы условно: `0xc1a4 bl 0x6bc4 → 0x6c44 bl 0x6948` (ветвь ненулевого возврата программы) и `0xc1e4 bl 0x6c5c` (после успешной программы при `fp!=0xffff`).
`[ГРАНИЦА]` Одна «первая физическая erase/program для main» статически не называется: ветви зависят от runtime-таблицы remap/BBT (`fp` из `0xd4f8`-базы), controller state и выбора блока; кроме того единицы NAND-адресов в PTBL не установлены.

---

## 1. (a) Callers `0x10fe50` и что после успеха

`[Статически]` Полный скан `BL 0x10fe50` (весь `.text`) — пять сайтов; контексты по байтам:
| call-site | аргумент | контекст | что после |
|---|---|---|---|
| `0x208ac` | `r0=0` | `0x2089c mov r2,#0x28; 0x208a0 mov r1,#0x78; bl 0xc1424; 0x208a8 mov r0,#0; bl 0x10fe50` | `0x208b0 cmp r0,#1` — UI-цикл обновления (сообщения экрана) |
| `0xcab1c` | `r0=0` | `0xcab10 mov r0,#0; bl 0x110108; mov r0,#0; bl 0x10fe50` | `0xcab20 bl 0x5593c` |
| `0x10be6c` | `r0=1` (mode 1) | `0x10be64 bl 0x1094e8; mov r0,#1; bl 0x10fe50` | `0x10be70 cmp r0,#0` — режим updater'а |
| `0x114338` | `r0=0` | `0x11432c mov r0,#0; bl 0x110108; mov r0,#0; bl 0x10fe50` | `0x11433c bl 0x312454` |
| `0x1268cc` | `r0=3` (mode 3) | `0x1268c4 bl 0x3316c; mov r0,#3; bl 0x10fe50` | `0x1268d0 bl 0x1261a4` |

`[Статически]` Успех verifier'а внутри wrapper:
```
10ff8c  bl 0x10f940            ; SUM32-проверка
10ff90  cmp r0,#0              ; (0x10ff90–94)
...     if ok -> 0x10f838      ; PTBL compare/update path
```
`[Статически]` `0x10f838` — PTBL-ветка (ищет route type 10, готовит `0x2083`/`0x2082` через `0x3122b4`/`0x110490`); затем route-dispatcher `0x10f6a8` (switch по типу маршрута):
* `r0==1` (`0x10f6e8`): `r4-1 < 0x7700` (граница числа 512-байтных единиц), `bl 0x2ea6c`, `bl 0x2ea84`, `bl 0x2ea90` (selector), `bl 0x2eadc` — **основное тело (main/ND1)**;
* `r0==3` (`0x10f760`): `r4-1 < 0xb800`, selector `0x6e00`;
* `r0==5` (`0x10f77c`): `0x110490` + `0x192bbc`, при несовпадении — `0x10f7a8` (`0x2082`), т.е. **условная PTBL-запись** (подробно проход 2).
`[ГРАНИЦА]` Режимы 0/1/3 wrapper'а дают разные ветки (UI, updater, mode 3); что именно запускает mode 3 (`0x1268cc`, вероятно длина/LEN-путь) — не доследовано; для main-записи релевантен путь mode 1 через verifier.

---

## 2. (b) NAND: erase/program-сайты и путь main до водителя

`[Статически]` База NAND-контроллера `0x21801000`: 17 загрузчиков литералов (`0x6088`, `0x69fc`, `0x6cc4`, `0x70bc`, `0x7480`, `0x817c`, `0x8868`, `0x8b60`, `0xa1c4`, `0xa988`, `0xb788`, `0xbce0`, `0xc484`, `0xc7a0`, `0xc9ec`, `0xcf20`, `0x235d30`), литералы `.text 0x6f00/0x8248/0xaf70/0xc558/0xd4f8/0x235e4c`.

**Erase-хелперы (positive control, команда `0x60`/`0xd0`):**
| функция | команда 0x60 | конфиг 0xd0 |
|---|---|---|
| `0x6948` | `0x69f8 mov r1,#0x60`; `0x6a04 strh r1,[r4,#0x10]` | `0x6a10 mov r1,#0xd0`; `0x6a18 strh r1,[r4,#0x18]` |
| `0x6c5c` | `0x6cbc mov r0,#0x60`; `0x6ccc strh r0,[r4,#0x10]` | `0x6cf4 mov r0,#0xd0`; `0x6cfc strh r0,[r4,#0x18]` |

`[Статически]` Callers: `0x6948` ← `0x6c44`, `0x7470`, `0x8014`, `0xceac`; `0x6c5c` ← `0x7eac`, `0x7f88`, `0x8a40`, `0x9ab8`, `0xa7e4`, `0xc1e4`, `0xc3d4`.

**Program-сайты (команда `0x80` + confirm `0x10`):**
| функция/ветвь | 0x80 | confirm |
|---|---|---|
| `0x7098`-ветвь | `0x7144 mov r0,#0x80`; `0x714c strh r0,[r6,#0x10]` | `0x717c` → `+0x1a` |
| `0x80f4`-ветвь | `0x8178/0x8184` | `0x81a0` → `+0x1a` |
| `0x8814`-ветвь | `0x8814/0x8848` | `0x8840` |
| `0xb6e0` | `0xb7a4 mov r0,#0x80`; `0xb7b0 strh r0,[r5,#0x10]` | далее `0x10`/`0x15` |
| `0xbcb8` | `0xbe18 strh r1,[r4,#0x10]` (r1=0x80) | `0xbe40` |
| `0xc234` (index 0) | `0xc480/0xc48c` | — |

`[Статически]` **Путь main-диапазона:**
```
235a40  bl 0x234b34             ; найти mapping
235a44–5c  проверки границ/длины
235a60  ldr r0,[r0]             ; база (logical start)
235a64  add r4,r4,r0            ; physical = remap + logical
235a68  cmp r7,#0
235a6c  bne 235a88
235a70–7c  r0=r4, r1=r5, r2=r6; bl 0xc234   ; index 0-путь (0x80 на 0xc48c)
235a88  r0=r4, r1=r5, r2=r6
235a94  bl 0xbeec               ; основной водитель записи
```
`[Статически]` Аргументы `0xbeec`: `r0` = physical/logical start после remap, `r1` = число 512-байтных единиц, `r2` = RAM-источник. Внутри `0xbeec` (0xbeec–0xc22c):
* `0xbf60 bl 0x8360` (ранний gate/состояние), `0xbf84 bl 0xae70`, `0xbfb4 bl 0x2c9c` (range/DMA-подготовка), `0xc01c bl 0x6e60` (block state/geometry);
* ветвь `fp==0xffff` → `0xc0b4 bl 0xb6e0` (программа, `0x80`@`0xb7b0`); частичная страница → `0xc0fc`/`0xc188 bl 0xbcb8` (read-merge + программа, `0x80`@`0xbe18`);
* `0xc1a4 bl 0x6bc4` (→ `0x6c44 bl 0x6948`, erase `0x60/0xd0`) — **после ненулевого возврата** программы (error/retry-ветвь);
* `0xc1e4 bl 0x6c5c` (erase `0x60/0xd0`) — **после успешной** программы `0xbcb8` при `fp!=0xffff`;
* `0xc1c0`/`0xc224 bl 0x6088` (служебная NAND-операция/статус).
`[Статически]` Т.о. в статическом префиксе main-пути **программирование (`0xb6e0`/`0xbcb8`) стоит по коду раньше достижимых erase-вызовов**; отдельного прохода «стереть весь старый main-диапазон до записи нового» в этом окне нет. Уточнение семантики ветвей (`fp`, `[r4+1]`, `0x6bc4`) — проход 2.

`[Positive control]** метода: NAND-команды находятся во всех известных местах, включая erase `0x60` (как в IPL-аналогии `0x8d78`); совпадение с прошлыми проходами по адресам `0x6ccc`/`0x714c`/`0x8184` — подтверждено независимо.

---

## 3. Границы / что осталось

1. `[ГРАНИЦА]` Не определена **единица** NAND-адресов и размеров в PTBL (поля `u32[4]`, `u32[5]`: `0x200/0x400`, `0x600/0x1000`, `0x6600/0x1000`, `0x10200/0x23600` …) — от этого зависит, какой PTBL-entry соответствует main и куда физически пишется.
2. `[ГРАНИЦА]` Первая физическая команда для main не одна: ветви `0xb6e0` vs `0xbcb8` vs `0xc234`, плюс условные erase; выбор зависит от runtime remap/BBT (`fp`, `[r4+1]`, `0x6e60`).
3. `[ГРАНИЦА]` Режимы wrapper'а и route type 1 → PTBL-mapping (selector `0x0a` → `0x235080` → index раздела 5) — в этом проходе не перепроверены по байтам до конца (использованы как рабочая гипотеза из прошлых проходов).
4. Не эмулировалось; `[Проверено на камере: нет]`.

## 4. Критика собственного вывода

1. Перечень callers и MMIO-сайтов — результат полного скана `BL`/литералов; positive control (5 сайтов wrapper, 17 загрузчиков NAND-базы, erase/program-сайты) — совпал с прошлыми проходами, но сами прошлые проходы могли использовать тот же код и те же смещения.
2. Утверждение «программа раньше erase в префиксе» справедливо только для статического порядка инструкций в `0xbeec`; ветви условны, и на конкретном runtime-пути порядок может быть иным (например, erase-ветвь `0x6c5c` может выполняться для *другого* блока/диапазона).
3. `0x2eadc/0x2ea90/0x312278/0x235080` — не дизассемблированы в этом проходе до байт (граница); вывод о «main идёт через `0x235a94`» опирается на прошлые проходы и на кодовое окружение `0x235a40–0x94`.
4. PTBL-поля интерпретированы по совпадению групп; единицы и семантика `u32[1..3]` не доказаны.
5. `[Проверено на камере: нет]`.

## 5. Воспроизведение

```sh
arm-none-eabi-objdump -D --start-address=0x10fe50 --stop-address=0x10ff60 /tmp/m1elf/text.elf  # wrapper, verifier call
arm-none-eabi-objdump -D --start-address=0x10f6a8 --stop-address=0x10f810 /tmp/m1elf/text.elf  # route dispatcher, main/PTBL ветви
arm-none-eabi-objdump -D --start-address=0x235a40 --stop-address=0x235ac0 /tmp/m1elf/text.elf  # physical start/units/RAM -> bl 0xbeec
arm-none-eabi-objdump -D --start-address=0xbeec --stop-address=0xc240 /tmp/m1elf/text.elf      # водитель: 0xb6e0/0xbcb8/0x6bc4/0x6c5c
arm-none-eabi-objdump -D --start-address=0x6948 --stop-address=0x6a30 /tmp/m1elf/text.elf      # erase 0x60/0xd0
arm-none-eabi-objdump -D --start-address=0x6c5c --stop-address=0x6d10 /tmp/m1elf/text.elf      # erase 0x60/0xd0 (второй)
python3 evidence/rea-main-write-x-gen.py
```
