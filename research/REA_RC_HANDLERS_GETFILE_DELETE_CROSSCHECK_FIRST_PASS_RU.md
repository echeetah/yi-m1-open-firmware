# REA RC handlers crosscheck, проход 1: GetFile / DeleteFile / DeleteMLFile — кадры, буферы, слоты

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-98`), проход 1.
Входы — только чтение `derived/trusted/text.decompressed` (SHA-256 сверен).
Evidence: [`evidence/rea-rc-handlers-x-first-pass.json`](../evidence/rea-rc-handlers-x-first-pass.json), генератор [`evidence/rea-rc-handlers-x-first-pass.py`](../evidence/rea-rc-handlers-x-first-pass.py) — **9 проверок, 0 расхождений, exit 0**.
Камера/прибор недоступны: всё `[Статически]` / `[Проверено на камере: нет]`.

---

## 0. Итог

`[Статически]` **GetFile `0x1550e8`** — `push {r1,r4,r5,r6,r7,sl,fp,lr}` (8 регистров, 32 Б, saved `lr` @ `sp+0x1c`), **без `sub sp`**; стекового буфера нет. Назначение — глобал **`0xc1514ad8`** (50 Б): `memset 0x32` (`0x1551a8/0x1551ac`), `memcpy` path `len=end−start` **без клампа** (`0x1551c8`). Первое referenced-поле после 50 Б — **`0xc1514b0c`** (offset `+0x34`): **min len 53** до первого байта, **56** — до полного слова. Смысл — целое DeleteFile (`0x155304: ldr fp,=0xc1514b0c; bl 0x191a4c; streq r0,[fp]`), в main-тексте write-only; новые данные согласуются с task-89 (мы независимо пересчитали).

`[Статически]` **DeleteFile `0x155290`** — `push {r4,r5,r6,r7,sl,fp,lr}` (7 регистров, 28 Б, saved `lr` @ `sp+0x18`), **без `sub sp`**; назначение — глобальный массив `ctx=0xc1515200`. **Важная поправка: stride слота = `0x38` (56 Б), а не `0x18`**: `0x15534c: rsb r3,sl,sl,lsl#3` + `0x155350: add r0,r0,r3,lsl#3` → `56*i`; данные слота — по `ctx+0x54+i*0x38+4` (52 Б). 30 слотов × `0x38` = `0x690`, ровно до **`ctx+0x6e4` = `0xc15158e4`** (следующая referenced-таблица файлов; литералы `0x15187c/0x152f40/0x154a94`).

`[Статически]` Клампится **только количество** строк (`0x155318/0x155320: cmp r0,#0x1e; movgt #30`), а **длина каждой строки** (`0x156c4c`) — нет (`memcpy 0x155358`). ⇒ при len > 52 строка переполняет свой слот в следующий; при len ≥ 1677 (от `ctx+0x58` до `ctx+0x6e4`) дотягивается до таблицы файлов.

`[Статически]` **DeleteMLFile `0x155380`** — тот же кадр (7 регистров), тот же `ctx+0x54`-массив, тот же stride `0x38` и та же unchecked-длина (`0x155474/0x155478`, clamp 30).

`[Статически]` **Сила: StartMovieStream > DeleteFile/DeleteMLFile > GetFile.** StartMovieStream (`0x155f88`, `push {r1,r2,r3,r4,r5,r6,r7,sl,fp,lr}`, saved `lr` @ `sp+0x24`) перезаписывает адрес возврата — PC-контроль, подтверждён live (зависание HTTP с power cycle). Delete* пишут в глобальный ctx (массив слотов + таблица файлов), saved `lr` не трогают — сильнее GetFile (тот пишет data-ячейки), но слабее StartMovieStream.

---

## 1. GetFile

`[Статически]` `0x1550e8: push {r1,r4,r5,r6,r7,sl,fp,lr}`; `0x155194 ldr r4,=0xc1514ab4`; `0x155198 add r5,r4,#0x24` → `0xc1514ad8`; `0x1551a8 mov r1,#0x32; 0x1551ac bl memset`; `0x1551b4/0x1551b8` start/end; `0x1551bc sub r2`; `0x1551c8 bl memcpy` — клампа нет.

`[Статически]` Переполнение: len 0..51 — буфер+паддинг; **53** — первый байт `c1514b0c`; **56** — всё слово. `c1514b0c` — write-only integer (удалённый нами ранее вывод повторно подтверждён сайтом `0x155304`).

## 2. DeleteFile / DeleteMLFile

`[Статически]` ctx `0xc1515200`; count `[ctx+0x50]` = число строк JSON, clamp 30. Слот: `ctx+0x54 + i*0x38`; данные `+4`, 52 Б. Запись `memcpy(dst=slot+4, src=string, len=0x156c4c(...))` без проверки len ≤ 52.

`[Статически]` Геометрия: 30×0x38=0x690; `ctx+0x54+0x690 = ctx+0x6e4 = 0xc15158e4` — таблица файлов (32 записи, литералы). Длинная строка (`file_list`) может выйти за массив в таблицу файлов и дальше к `ctx+0xee4/+0xef0/+0xf00` (при ~4 КБ лимита request-line это достижимо).

`[ГИПОТЕЗА]` Порча таблицы файлов может повлиять на file-команды (индексы/записи), но потребителей слотов/таблицы в этих окнах мы не проследили — граница.

## 3. Сравнение с StartMovieStream

| обработчик | кадр | sink | saved lr | min len до PC | статус |
|---|---|---|---|---|---|
| StartMovieStream `0x155f88` | 10 regs, 40 Б, без `sub sp` | стек `sp+4`/`sp+1` | `sp+0x24` | 35 Б (`ViewSize`) | PC-контроль, live-подтверждён |
| DeleteFile `0x155290` | 7 regs, 28 Б | ctx slots | не трогает | — | порча ctx/таблицы, без PC |
| DeleteMLFile `0x155380` | 7 regs | ctx slots | не трогает | — | то же |
| GetFile `0x1550e8` | 8 regs, 32 Б | глобал `c1514ad8` | не трогает | — | data-ячейки, без PC |

## 4. Критика

1. `[Статически]` Поправка stride `0x38` — по инструкциям `0x15534c/0x155350` и `0x155474/0x155478`; task-подсказка `0x18` не соответствует коду.
2. `[Статически]` Потребители ctx-слотов/таблицы файлов не локализованы — эффект длинного переполнения Delete* не оценён до конца (bounded).
3. `[ГИПОТЕЗА]` Достижимость 1677+ Б `file_list` ограничена request-line capacity (runtime); статический default 0xfff делает это возможным.
4. `[Проверено на камере: нет]` Ничего не отправлялось.

## 5. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-rc-handlers-x-first-pass.py   # 9 checks, 0 fails, exit 0
arm-none-eabi-objdump -D --start-address=0x1550e8 --stop-address=0x155200 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x155290 --stop-address=0x155380 /tmp/m1elf/text.elf
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
