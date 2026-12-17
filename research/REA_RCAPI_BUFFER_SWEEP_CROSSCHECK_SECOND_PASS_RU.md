# REA: свип 45 RC-обработчиков, проход 2 — независимая проверка кандидатов через GNU objdump

Дата: 2026-10-25, Europe/Belgrade. Роль: независимый аудитор (`task-84`, проход 2).
Продолжение: [REA_RCAPI_BUFFER_SWEEP_CROSSCHECK_FIRST_PASS_RU.md](REA_RCAPI_BUFFER_SWEEP_CROSSCHECK_FIRST_PASS_RU.md).
Только статика, read-only; камера/прибор не использовались. `[Проверено на камере: нет]`.
Evidence: [`evidence/rea-rcapi-bufsweep-x-second-pass.json`](../evidence/rea-rcapi-bufsweep-x-second-pass.json), генератор [`evidence/rea-rcapi-bufsweep-x-second-pass.py`](../evidence/rea-rcapi-bufsweep-x-second-pass.py) — **20/20, exit 0**. Проход 1: 9/9.

---

## 1. Метод прохода 2

`[Статически]` Проверка сделана **другим инструментом**: все окна — `arm-none-eabi-objdump -D 2.46.1`, ключевые литералы читаются напрямую из `.text` (`struct.unpack`), а не через Capstone-граф прохода 1. Проверки:

| # | Проверка | Деталь |
|---:|---|---|
| 1 | pass 1 зелёный | 9/9 |
| 2 | положительный контроль: свип нашёл `UploadML` | `memcpy(0xc15160f0, …, len)` c `dst=0xc15160f0` |
| 3 | положительный контроль: `memset15` | `len == ['const', 15]` |
| 4 | `UploadML`: `mov r1,#15; bl 0x18e000` | окно `0x155544–0x1555e8` |
| 5 | `UploadML`: `bl 0x156c4c` → `bl 0x18dbb0`, без `cmp` длины | ручная проверка окна |
| 6 | `GetFile`: `memset0(dst, 50)` | `mov r1,#0x32; bl 0x18e000` |
| 7 | `GetFile`: тот же `dst` в `memcpy`, `len=end−start`, без `cmp` | `sub r2,r2,r0` → `bl 0x18dbb0` |
| 8 | `GetFile`: ключ `path` читается pc-relative | `add r1,pc,…` (литерал `0x1553f8`) |
| 9 | `DeleteFile`: ключ `file_list` | `add r1,pc,…` (литерал `0x155440`) |
| 10 | `DeleteFile`: число строк ограничено 30 | `cmp r0,#0x1e` + `movgt r0,#0x1e` |
| 11 | `DeleteFile`: на элемент `bl 0x156c4c` → `memcpy`, `cmp` на длину нет | окно `0x155290–0x155380` |
| 12 | `DeleteMLFile`: тот же паттерн `ctx+0x54` | окно `0x155380–0x1554a0` |
| 13 | `StartMovieStream`: три ключа `path`/`ViewSize`/`FrameRate` | литералы `0x1553f8`, `0x1561d8`, `0x1561e4` |
| 14 | `StartMovieStream`: `dst` `path` = `0xc1514b60` | `[0x1561f0]=0xc1514b60` |
| 15 | `StartMovieStream`: `ViewSize → sp+4`, `FrameRate → sp+1` | `add r0,sp,#4` / `add r0,sp,#1` + `bl 0x18dbb0` |
| 16 | `RCMFAdjust`: `memcpy(sp, value, end−start)` без `cmp` | окно `0x1562a0–0x156340` |
| 17 | `RCDShootCntSet`: `memcpy(sp+1, value, end−start)` без `cmp` | окно `0x156378–0x156400` |
| 18 | негативный контроль: константные `memcpy` не в кандидатах | `r2=5`/`r2=3` в `StartMovieStream` рядом |
| 19 | `GetFile`: 50 — это `memset`, а не длина `memcpy` | в окне нет `mov r2,#0x32` перед memcpy |
| 20 | все кандидаты — обработчики таблицы `0x6b86ac` | `0x1550e8, 0x155290, 0x155380, 0x155f88, 0x1562a0, 0x156378` |

`[Статически]` Инструментальная деталь: GNU objdump печатает targets без `0x`, immediate в десятичном виде и добавляет `@ <addr>`-комментарии; в pass 2 это нормализуется перед сравнением. `BX` binutils 2.46.1 печатает как `msr SP_hyp` (известный дефект) — в проверках это не затрагивалось.

## 2. Подтверждённые кандидаты (по второму инструменту)

`[Статически]` Подтверждены все кандидаты прохода 1; ниже — с уточнёнными источниками длины и ёмкостями:

```
UploadML  0x155544: memset0(0xc15160f0,15); memcpy(0xc15160f0, value, len=0x156c4c)   cmp длины: нет
GetFile   0x1550e8: memset0(0xc1514ad8,50); memcpy(0xc1514ad8, path_value, end-start) cmp длины: нет
DeleteFile 0x155290: для i<min(count,30): memcpy(ctx+0x54+i*0x18+4, str_i, end-start_i) cmp длины: нет
DeleteMLFile 0x155380: то же (r5+0x54), длина = r1-r0
StartMovieStream 0x155f88: memcpy(0xc1514b60, path, len); memcpy(sp+4, ViewSize, len); memcpy(sp+1, FrameRate, len)
RCMFAdjust 0x1562a0: memcpy(sp, Operation, end-start)
RCDShootCntSet 0x156378: memcpy(sp+1, Cnt, end-start)
```

`[Статически]` Сравнение с `UploadML` (положительный контроль): та же схема «поле JSON → длина `end−start` → `memcpy` в фиксированный адрес без сравнения», но различаются адреса/ёмкости/владельцы:
* `UploadML` — 15 Б в `ctx+0xef0` (`0xc15160f0`);
* `GetFile` — **50 Б** в `0xc1514ad8`, причём следующий известный регион — RC-ячейки `0xc1514b14+` (общие с сеттерами настроек) ⇒ переполнение задевает не «пустоту», а состояние настроек;
* `DeleteFile`/`DeleteMLFile` — массив `ctx+0x54 + i*0x18` (30 слотов), длина каждой строки не ограничена;
* `StartMovieStream` — три копии, две из них в **сохранённые регистры кадра** (`sp+4`, `sp+1` при `push {r1,r2,r3,r4,r5,r6,r7,sl,fp,lr}` без `sub sp`) ⇒ потенциально запись в сохранённый `lr`;
* `RCMFAdjust`/`RCDShootCntSet` — стек (кадр не измерен).

## 3. Поправки/уточнения к проходу 1

1. `[Статически]` Автоматический флаг `cmp` в свипе прохода 1 **ненадёжен**: например, `GetFile` помечен `cmp=True` из-за постороннего `cmp r2,#3` в том же окне, хотя между вычислением длины (`0x1551bc sub r2,r2,r0`) и `memcpy` (`0x1551c8`) сравнения нет. В проходе 2 проверка ручная — кандидат подтверждён как unbounded.
2. `[Статически]` Число кандидатов прохода 1 (3 по автоматическому фильтру «фикс. dst + не const len») расширено ручным разбором до 7 за счёт копий со стековым `dst` (`StartMovieStream`, `RCMFAdjust`, `RCDShootCntSet`) и табличных `dst` (`DeleteFile`/`DeleteMLFile`), которые автоматический фильтр относил к `dst=reg`.
3. `[Статически]` `GetFile` подтверждён как «50 — это `memset`, а memcpy берёт длину из `path`»: в окне нет `mov r2,#0x32` перед `memcpy`; это отвечает на вопрос (b) «есть ли clamp» — clamp'а нет.
4. `[Статически]` `sprintf` в обработчиках таблицы не найден (есть только `memcpy`/`memset`); `sprintf`-подобный код — в файловом диспетчере `0x152e80`, вне 45 обработчиков.

## 4. Итог (e)

`[Статически]` `UploadML` не уникален: в таблице 45 команд найдено ещё **6** обработчиков той же категории (плюс один пограничный `GetFileList`):
* `GetFile` — 50-Б глобал рядом с RC-ячейками;
* `DeleteFile`, `DeleteMLFile` — таблица строк в `ctx`;
* `StartMovieStream` — глобал `0xc1514b60` + стек `sp+4/sp+1` (наиболее опасен по классу);
* `RCMFAdjust`, `RCDShootCntSet` — стек;
* `GetFileList` — стек, длина из имени файла (внешний источник).
`[ГИПОТЕЗА]` Эффекты (порча полей `ctx`/RC-ячеек, перехват `lr` на стеке) не измерены; стек-кадры не картированы. `[Проверено на камере: нет]` — живых запросов не было.

## 5. Критика собственного вывода (проход 2)

1. `[Статически]` Оба прохода читают один образ; независимость инструментальная (Capstone vs objdump), а не независимость модели LZSS `derived/trusted/*`.
2. `[Статически]` objdump-окна проверяют выбранные адреса; полнота «нет других кандидатов» ограничена телом обработчиков и не включает вызовы на глубине ≥2 (helper → helper), а также косвенные вызовы.
3. `[Статически]` Ёмкости буферов установлены только там, где есть константный `memset` (`UploadML` 15, `GetFile` 50); для `StartMovieStream`/`RCMFAdjust`/`RCDShootCntSet`/`DeleteFile` точные размеры не измерены (граница).
4. `[Статически]` `len=end−start` принято по `0x156c4c`/`0x156b94`; тела этих функций не разбирались.
5. `[ГИПОТЕЗА]` «Переполнение в сохранённый `lr`» у `StartMovieStream` — по отсутствию `sub sp` и расположению `sp+1/sp+4`; нужна карта кадра/эмуляция.
6. `[Проверено на камере: нет]` Доступность HTTP и поведение камеры не проверялись; выводы — о сохранённом образе v3.2-int.

## 6. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-rcapi-bufsweep-x-first-pass.py    # 9/9
python3 evidence/rea-rcapi-bufsweep-x-second-pass.py   # 20/20
arm-none-eabi-objdump -D --start-address=0x1550e8 --stop-address=0x1552a0 /tmp/m1elf/text.elf  # GetFile
arm-none-eabi-objdump -D --start-address=0x155f88 --stop-address=0x156118 /tmp/m1elf/text.elf  # StartMovieStream
```
