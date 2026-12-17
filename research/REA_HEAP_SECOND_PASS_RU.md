# REA heap, проход 2: независимая перепроверка и финальные числа

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-36`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), таблица секций загрузчика, evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1 как второй декодер** — 8 окон по VMA + независимый BL-census по всему `.text` (Capstone) + повторное чтение таблицы секций.
Камера/прибор не использовались, код не исполнялся.
Evidence: [`evidence/rea-heap-second-pass.json`](../evidence/rea-heap-second-pass.json), генератор [`evidence/rea-heap-second-pass.py`](../evidence/rea-heap-second-pass.py) — **18 проверок, 0 расхождений, 8 окон**.
Проход 1: [REA_HEAP_FIRST_PASS_RU.md](REA_HEAP_FIRST_PASS_RU.md), [`evidence/rea-heap-first-pass.json`](../evidence/rea-heap-first-pass.json).

---

## 1. Итог перепроверки (18/18, 0 расхождений)

| Что | Проверка | Итог |
|---|---|---|
| Регионы из таблицы секций | `.bss 0xc1400000/0x1bc1fc`, `.noinit 0xc15bc200/0x1b994`, **`.heap 0xc15d7ba0/0x100000`**, **`.rtosmem 0xc16d7ba0/0x13a500`**, `.stack_usr 0xc18120a0/0x1000` | OK |
| Границы heap согласованы | `0xc16d7ba0 + 0x13a500 = 0xc18120a0` (литерал heap-end) | OK |
| Стартовая инициализация | `0x2070–0x2084`: `[0xc15cb6dc]=0xc16d7ba0`, `[0xc15cb6e0]=0xc18120a0`; `0x2088 b 0x5304` | OK |
| Литералы | `0x2154/0x2158/0x215c/0x2160` = `0xc16d7ba0/0xc15cb6dc/0xc18120a0/0xc15cb6e0` | OK |
| Состояние аллокатора | `0xc15ca5cc` (литерал `0x463c`) | OK |
| `alloc 0x4478` | `cmp #0x10`, `addcs #7`, `biccs #7`, `movcc #0x10`, `bl 0x5384`, first-fit `0x42bc`, `cmp #0x18`/`bcc` split, `bl 0x442c/0x432c`, in-use бит `orr #1`, `bl 0x5394` | OK |
| `free 0x4514` | заголовок `ptr−8`, `ldmdb`, `bic #1`, `tst #1` | OK |
| `heap init 0x4594` | `add #0x14` (первый блок), `sub #0x10`, накладные `0x24`, `add #0xc` (вторая граница) | OK |
| `pool allocate 0x4156a4` | count `[pool+4]`, кучи `[pool+0xc+4i]`, вызов `0x4155c0(heap,size)` | OK |
| `bump 0x4155c0` | `[heap]` = остаток, выравнивание 4 (`and #3`), `subcs`, `strcs [r0],#4`, `movcc #0` | OK |
| `block pool create 0x19832c` | валидация flags/item-size/count; **`0x1983f4: bl 0x4478`** — блок берётся из heap | OK |
| Буфер `0xc159c838` | литерал таблицы `0x308318` | OK |
| `"MEMORY FULL"` | байты по `0x1160bc`; `0x115e00 add r2,pc,#0x298` → строка сервисной команды | OK |
| Строки «Memory usage» | три копии `0x4b86c8`, `0x502a80`, `0x943990`, включая `"alloc failure count: %d"` | OK |
| Числа прохода 1 | `.rtosmem 0x13a500`, `.heap 0x100000`, статика `0x1bc1fc+0x52e50+0x1b994 = 2 271 712` | OK |
| BL-census (независимый) | **task_create `0x2eac` — 115**, block_pool_create `0x19832c` — 11, heap_alloc `0x4478` — 4 | OK |

## 2. Уточнения после второго декодера

1. `[Статически]` **`.rtosmem` = 0x13a500 = 1 287 424 Б** — подтверждено и таблицей, и символом конца heap; upstream-документ был прав, ранняя черновая арифметика (1 288 448) — ошибка.
2. `[Статически]` **`.heap` = 0x100000 = 1 048 576 Б** — в таблице загрузчика есть, но в `.text/.rodata/.data` **нет ни одной ссылки** на базу/размер; для этого образа регион не подключён.
3. `[Статически]` **Census: 115** прямых call sites создания задач (в проходе 1 было «~110» — исправлено), 11 созданий блочных пулов, 4 прямых вызова heap-alloc.
4. `[Статически]` «MEMORY FULL» — не malloc panic, а строка ошибки сервисной команды (рядом `FOCUS NG`, `STROBE CHARGE NG`), подтверждено и байтами, и PC-relative ссылкой.
5. `[Статически]` Диагностические строки «Memory usage/alloc failure count/Stack bottom has been overwritten» существуют в трёх копиях, но прямых ссылок нет; инкремент счётчика `0xc15cb6e4` не доказан.

## 3. (a)–(e): финальные ответы с числами

### (a) Общий heap/аллокатор
`[Статически]` **Один wired heap:** `[0xc16d7ba0, 0xc18120a0)` = **1 287 424 Б (0x13a500)**, задаётся в стартовом коде `0x2070–0x2084`, состояние в `0xc15ca5cc`, first-fit аллокатор `0x4478` / free `0x4514` / init `0x4594`, выравнивание 8, минимум `0x10`, split при остатке ≥ `0x18`, накладные ≈ `0x24` Б + 8–16 Б/блок.
`[Статически]` Регион `.heap` **1 048 576 Б (1 МиБ)** в карте есть, но **не подключён** к этому образу (нет ссылок) — резерв/другой этап.

### (b) Фиксированные пулы
`[Статически]` `0x4156a4` → `0x4155c0`: пул = список внешних блоков, внутри блока — линейный bump-аллокатор (`[heap]` = остаток, align 4). Используется HTTP-сервером и др. RTOS-блочные пулы (`0x19832c`, 11 call sites) выделяют `item_size×count` **из heap** через `0x4478` (пример: 48 КиБ = `0xc000`, count 1). Буфер `0xc159c838` — в `.bss`, ссылка из таблицы `0x308318`, размер статически не установлен. Плюс 8 фиксированных стеков исключений по 4 КиБ.

### (c) Статистика
`[Статически]` «MEMORY FULL» (`0x1160bc`) — сервисная ошибка, не OOM-handler. Отчёт «Memory usage: Text/Data/Bss/Stack» + «alloc failure count: %d» + «Stack bottom has been overwritten» — три копии в `.rodata`, прямых ссылок нет; счётчик `0xc15cb6e4` — кандидат (не доказан). Отдельного OOM-assert нет: аллокатор возвращает NULL.

### (d) Оценка запаса
`[Статически]` Wired-динамика: **1 287 424 Б**. Стартовые потребители: 115 стеков задач + 11 блочных пулов + 4 прямых alloc-вызова (размеры статически не суммированы: каждый task-create несёт свой стек).
`[ГИПОТЕЗА]` Свободный остаток — **десятки–сотни КБ** при 1.23 МиБ heap и накладных 8–16 Б/блок; точное число требует либо census всех стеков/пулов, либо runtime (`Memory usage`-диагностика / чтение счётчиков на камере). 1 МиБ `.heap` в запас **не входит**.

### (e) Вывод
1. **Heap «на десятки–сотни КБ» есть:** 1 287 424 Б с реальным first-fit аллокатором.
2. **Только маленькими пулами дело не ограничивается:** блочные пулы до 48 КиБ из heap, пуловый аллокатор поверх внешних блоков, 8×4 КиБ стеков.
3. **Регион `.heap` 1 МиБ — не доступен** этому образу (нет ссылок), его нельзя считать запасом.
4. Для задач «десятки–сотни КБ» запас структурно достаточен `[ГИПОТЕЗА]`; ответ «сколько свободно прямо сейчас» — только runtime.

## 4. Критика собственного вывода

1. `[Статически]` Размеры регионов взяты из таблицы секций загрузчика (не из `derived/trusted/*`); SHA-256 таблицы зафиксирован, но сама таблица — внешний файл.
2. `[Статически]` «`.heap` не подключён» — проверка по сырым словам в трёх секциях; вычисляемая база (например `rtosmem_start − 0x100000`) не исключена полностью.
3. `[ГИПОТЕЗА]` Оценка свободного запаса порядковая: 115 task-create и 11 block-pool call sites не сведены в таблицу стеков/размеров; реальные стеки могут отличаться от типовых.
4. `[Статически]` Счётчик `0xc15cb6e4` и «Memory usage»-строки — кандидаты; их достижимость/инкремент не доказаны.
5. `[Проверено на камере: нет]` Живые значения free/used/watermark не читались; устройство не использовалось.

## 5. Воспроизведение

```sh
python3 evidence/rea-heap-first-pass.py     # exit 0 -> evidence/rea-heap-first-pass.json
python3 evidence/rea-heap-second-pass.py    # 18/18, 0 mismatches -> evidence/rea-heap-second-pass.json
arm-none-eabi-objdump -D --start-address=0x2070 --stop-address=0x208c /tmp/m1elf/text.elf   # heap bounds init
arm-none-eabi-objdump -D --start-address=0x4478 --stop-address=0x4514 /tmp/m1elf/text.elf   # alloc
arm-none-eabi-objdump -D --start-address=0x4514 --stop-address=0x4594 /tmp/m1elf/text.elf   # free
arm-none-eabi-objdump -D --start-address=0x4594 --stop-address=0x4638 /tmp/m1elf/text.elf   # init
arm-none-eabi-objdump -D --start-address=0x4156a4 --stop-address=0x4156f0 /tmp/m1elf/text.elf # pool allocate
arm-none-eabi-objdump -D --start-address=0x4155c0 --stop-address=0x4155e8 /tmp/m1elf/text.elf # bump allocator
```
