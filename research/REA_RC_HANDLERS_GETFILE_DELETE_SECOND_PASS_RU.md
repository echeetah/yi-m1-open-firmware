# REA RC handlers, проход 2: независимая перепроверка (objdump)

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-95`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1** — 8 окон + пересчёт длин/слотов; Capstone только для разрешения литералов.
Камера/прибор не использовались, на камеру ничего не отправлялось.
Evidence: [`evidence/rea-rc-handlers-second-pass.json`](../evidence/rea-rc-handlers-second-pass.json), генератор [`evidence/rea-rc-handlers-second-pass.py`](../evidence/rea-rc-handlers-second-pass.py) — **14 проверок, 0 расхождений, 8 окон**.
Проход 1: [REA_RC_HANDLERS_GETFILE_DELETE_FIRST_PASS_RU.md](REA_RC_HANDLERS_GETFILE_DELETE_FIRST_PASS_RU.md), [`evidence/rea-rc-handlers-first-pass.json`](../evidence/rea-rc-handlers-first-pass.json).

---

## 1. Итог перепроверки (14/14, 0 расхождений)

| Проверка | Итог |
|---|---|
| GetFile: `bzero 0x32` по `0xc1514ad8` (`0x1551ac bl 0x18e000`), memcpy `0x1551c8 bl 0x18dbb0` с `len = end−start` (`0x1551bc sub`) | OK |
| GetFile-эпилог `0xa3908`: `mov r0,#0; pop {r1,r4,r5,r6,r7,sl,fp,pc}` (8-словный кадр, `lr` `sp+0x1c`) | OK |
| GetFile ключ `"path"` по `0x1553f8` (add r1,pc,#180,30) | OK |
| DeleteFile: `"file_list"`, count clamp `cmp #0x1e/movgt #0x1e`, dst `ctx+0x54+56*i+4` (`0x155348 add #0x54; 0x15534c rsb; 0x155350 lsl; 0x155354 add #4`), `memcpy 0x18dbb0` | OK |
| Delete*/GetFile эпилог `0x10754`: `mov r0,#0; pop {r4,r5,r6,r7,sl,fp,pc}` (7-словный кадр, `lr` `sp+0x18`) | OK |
| DeleteMLFile: та же slot-математика (`0x155468 add #0x54; 0x155474 rsb; 0x155478 lsl; 0x15547c add #4; 0x155480 bl memcpy`), clamp 30 | OK |
| Slot reader A `0x151a84-0x151ab0`: `ctx+0x54+56*i`, strlen, matched → `[slot]=candidate` | OK |
| Reader A: unmatched → `[slot]=-1`, действие только при `[slot]!=-1` | OK |
| Reader B `0x151b9c-0x151bf8`: тот же stride; matched → `[slot]=[candidate+off]` | OK |
| Min len до `0xc1514b0c`: 53 (байт) / 56 (слово); паддинг `0x4b0a/0b` | OK |
| Slot stride `0x38` (56), буфер `+4` (52 Б), регион `ctx+0x54..ctx+0x6e4` | OK |
| Кадры: GetFile 8 слов `lr sp+0x1c`; Delete* 7 слов `lr sp+0x18`; `sub sp` нет; копий в кадр нет | OK |
| Positive control: `0x18e000` (memset/bzero), `0x18dbb0` (memcpy) | OK |
| Согласованность с проходом 1 (в т.ч. strength-ранжирование) | OK |

## 2. Финальные ответы

**(a) Кадры.** `GetFile`: `push {r1,r4,r5,r6,r7,sl,fp,lr}` (8 слов), без `sub sp`, `lr` `sp+0x1c`, эпилог `0xa3908`. `DeleteFile`/`DeleteMLFile`: `push {r4,r5,r6,r7,sl,fp,lr}` (7 слов), без `sub sp`, `lr` `sp+0x18`, эпилог `0x10754`. **Ни один не копирует вход в кадр** — sink'и только глобальные/ctx, поэтому PC-контроля здесь нет.

**(b) GetFile.** `[Статически]` Структура `0xc1514ab4`; буфер `0xc1514ad8` (50 Б): `0x1551a8 mov r1,#0x32; 0x1551ac bl 0x18e000` (bzero), затем `0x1551b0-0x1551c0` (start/end → `len=end−start`, src=start+база) и `0x1551c8 bl 0x18dbb0` (memcpy) **без clamp**. Min len до первого referenced-поля `0xc1514b0c`: **53** (один байт), **56** (полное слово); поле — целое, **write-only** в DeleteFile (`0x155304 ldr fp,=0xc1514b0c; 0x191a4c; 0x15530c streq r0,[fp]`), читателей нет. Далее `0xc1514b10..b4c` — настройки/статус, `0x4b50/b60` — запись StartMovieStream, `0x4b90..bb0` — payload; потребители — обработчики/ответы, эффект — data-only (по `REA_GETFILE_MAP_*`).

**(c) DeleteFile/DeleteMLFile.** `[Статически]` Ключ `"file_list"` (len 9); count из entry — clamp **только числа строк** до 30 (`cmp #0x1e/movgt #0x1e`); каждая строка: `len = end−start` (`0x156c4c`), **без clamp**. Слот: **stride `0x38` (56), не `0x18`** — оба обработчика считают `56*i`; `+0x00` = entry pointer/`-1` (пишется читателями), `+0x04` = буфер 52 Б; регион `ctx+0x54..ctx+0x6e4` (30×0x38).
Что затаптывается: `len=53` → первый байт `word0` следующего слота; `len=57` → его строковый буфер; слот 29 при `>52` → `ctx+0x6e4` (referenced-поле); длинная строка (до ~4 КБ request-line) → `ctx+0xee4/+0xeec/+0xef0/+0xf00` (флаги, state, имя UploadML, 404-флаг).
Читатели: `0x151a58` и `0x151b74` (косвенные ссылки через литеральные слоты `0x152bd0`/`0x154cbc`): итерируют `i<ctx+0x50`, `strlen(slot+4)` + `strcmp`, matched → `slot[0]=candidate pointer`, unmatched → `slot[0]=-1`, затем действие по слотам с `[slot]!=-1` (`0x15f5d0` / `0x161f94`). **`slot[0]` перезаписывается до использования**, цель действия берётся из списка кандидатов, не из строки → байты переполнения не становятся разыменованным указателем.

**(d) Сила.** `[Статически]` **StartMovieStream (PC-контроль, live-confirmed) ≫ GetFile ≥ DeleteFile/DeleteMLFile (data-only/DoS)**. GetFile — порча RC-ячеек настроек/статуса/payload (первое поле write-only) → неверное поведение/краш. Delete* — межслотовая порча и порча ctx-полей (`+0xee4`, `+0xeec`, `+0xef0`, `+0xf00`) → логические ошибки/частичные или неверные удаления/DoS; примитива записи по адресу/PC нет.

## 3. Критика собственного вывода

1. `[Статически]` Задание предполагало stride `0x18`; доказано `0x38` — вывод исправлен; если у основного агента иное, нужна сверка.
2. `[Статически]` Списки кандидатов читателей слотов не декодированы; «атакующий указатель не разыменовывается» опирается на порядок перезаписи `slot[0]`.
3. `[Статически]` Потребитель `0xc1514b0c` взят из `REA_GETFILE_MAP_*` (по заданию не переделывался).
4. `[ГИПОТЕЗА]` Максимальная длина строки ограничена request-line (~0xfff default, runtime-конфиг) — не перемерялось.
5. `[Проверено на камере: нет]` Ничего не отправлялось.

## 4. Воспроизведение

```sh
python3 evidence/rea-rc-handlers-first-pass.py     # exit 0 -> evidence/rea-rc-handlers-first-pass.json
python3 evidence/rea-rc-handlers-second-pass.py    # 14/14, 0 mismatches
arm-none-eabi-objdump -D --start-address=0x1550e8 --stop-address=0x155290 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x155290 --stop-address=0x155380 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x155380 --stop-address=0x1554a0 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x151a58 --stop-address=0x151cc0 /tmp/m1elf/text.elf
```
