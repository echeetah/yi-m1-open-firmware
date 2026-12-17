# REA RCMFAdjust/RCDShootCntSet, проход 1: байт-прозрачность Operation/Cnt, длины 31/26

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-103`, направление 2).
Входы — только чтение: `derived/trusted/{text,rodata,data}.decompressed` (SHA-256 сверены), базовые проходы `REA_MOVIESTREAM_TRANSPARENCY_*`, `REA_HTTP_SAFE_TARGETS_*`.
Метод: Capstone 5.0.7, дизассемблирование обработчиков/геттера/эпилогов, разрешение литералов, расчёт длин/байтов.
Камера/прибор не использовались, на камеру **ничего не отправлялось**. Всё `[Статически]`; runtime — `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.
Evidence: [`evidence/rea-rcmf-rcd-bytes-first-pass.json`](../evidence/rea-rcmf-rcd-bytes-first-pass.json), генератор [`evidence/rea-rcmf-rcd-bytes-first-pass.py`](../evidence/rea-rcmf-rcd-bytes-first-pass.py) — exit 0.

---

## 1. (a) Общий тракт подтверждён

`[Статически]` Таблица команд `0x6b86ac`: **RCMFAdjust → `0x1562a0`**, **RCDShootCntSet → `0x156378`**.
`[Статически]` Диспетчер тот же: `0x14f5a4 ldr r0,[r4,#8]; add r0,#7` → `0x14f5ac bl 0x14f3f8` (**URL-decode на месте**) → `0x14f5b0/5b8 strlen 0x190130` по декодированной строке → `0x14f5c8 bl 0x15674c` (JSON-роутер). Токенизатор `0x1600cc`; ключи ищутся общими хелперами (`0x156a24`/`0x156aec` у RCMFAdjust, `0x15699c`/`0x156aec` у RCDShootCntSet); значения — через **общий геттер `0x156c0c`**: `r0 = entry[+0x14]`, `r1 = entry[+0x18]` — сырые смещения в decoded-буфер. Отдельного парсера/нормализации у обеих команд нет.

## 2. (b) Байт-прозрачность — та же, что у ViewSize

`[Статически]` Тот же путь, что в `REA_MOVIESTREAM_TRANSPARENCY_*` (live-confirmed шаблон):
| Байт | Проходит? | Механизм |
|---|---|---|
| `0x00` | **НЕТ** | `%00` → NUL → `strlen 0x190130` обрывает запрос до токенизации |
| `0x22` `"` | только как 2-й байт escape `\"` (в копии `0x5c,0x22`) | одиночная завершает JSON-строку |
| `0x5c` `\` | только внутри валидного JSON-escape | иначе ошибка токенизатора `0x1601c0` |
| control `0x01–0x1f`, `0x7f` | **ДА** через `%XX` | сканер реагирует только на `0x22`/`0x5c`/NUL |
| `0x80–0xff` | **ДА** через `%XX` | UTF-8 не валидируется |
| `0x25` `%`, `0x2b` `+` | слать `%25`/`%2B` | одиночные интерпретируются декодером (`+`→`0x20`) |

`[Статически]` Смещения `entry.start/end` — сырые позиции decoded-буфера; `memcpy` копирует байты как есть (без unescape), как доказано для `0x154c44`/`StartMovieStream`.

## 3. (c) Длины 31 и 26 достижимы

### RCMFAdjust `0x1562a0`
`[Статически]` Кадр: `push {r1,r2,r4,r5,r6,r7,sl,lr}` (8 слов), **без `sub sp`**, `lr` = **`sp+0x1c`**.
Prefill: `0x1562ac bl 0x156c70` задаёт `r2=ip=6`, затем `0x1562b0 ldr r1,=<default Operation>`; `0x1562b4 bl 0x163544` (memcpy-в-sp) копирует 6 байт дефолтного значения на `sp`.
Sink: `0x1562f8 bl 0x156c0c` → `0x156300 sub r2,r1,r0` (len=end−start) → `0x156304 add r1,r0,r5` (src) → `0x156308 mov r0,sp` → `0x15630c bl 0x18dbb0` (memcpy) — **dst `sp+0`, без clamp**.
После memcpy: только `strcmp`-обёртки `0x29e98`/`0x1901dc` против фиксированных строк Operation на `sp`; затем `b 0x10158c` (fail) или `b 0x799ac` (success) — оба: `mvn/mov r0; pop {r1,r2,r4,r5,r6,r7,sl,pc}`.
`[Статически]` **Payload: 31 байт** = 28 filler + **3 адресных байта** (смещения 28..30 относительно value); старший байт сохранённого `lr` (`sp+0x1f`) остаётся `0x00` (исходный `0x0015xxxx`) → **3-байтный `.text`-адрес без NUL**. Полная 4-байтная запись `lr` — 32 байта.

### RCDShootCntSet `0x156378`
`[Статически]` Кадр: `push {r1,r4,r5,r6,r7,sl,lr}` (7 слов), **без `sub sp`**, `lr` = **`sp+0x18`**.
Prefill: `0x156384 bl 0x156c70` задаёт `r2=ip=3`, затем `0x156388 ldr r1,=<default Cnt>`; `0x156390 bl 0x18dbb0` копирует 3 байта на `sp+1`.
Sink: `0x1563dc bl 0x156c0c` → `0x1563e4 sub r2,r1,r0` → `0x1563e8 add r1,r0,r5` → `0x1563ec add r0,sp,#1` → `0x1563f0 bl 0x18dbb0` — **dst `sp+1`, без clamp**.
После memcpy: `0x1563f8 bl 0x191a74` (**strtol base 10**) над `sp+1`, `0x1563fc str r0,[0xc1514b98]`, ответ, `b 0x124548` (`mov r0,#0; pop {r1,r4,r5,r6,r7,sl,pc}`) / fail `b 0x1134bc`.
`[Статически]` **Payload: 26 байт** = 23 filler + **3 адресных байта** (смещения 23..25); `sp+0x1b` (старший байт `lr`) остаётся `0x00` → 3-байтный PC. Полная запись `lr` — 27 байт.

## 4. (d) Требования к байтам payload и ёмкость

`[Статически]` Filler — например `"A"` (0x41); три адресных байта должны быть **без `0x00`, `0x22`, `0x5c`** (0x22 не поставить одиночно, 0x5c требует escape-пары). Проверка кандидатов из `REA_HTTP_SAFE_TARGETS_*`:
| Адрес | 3 младших байта | Годен? | Что делает |
|---|---|---|---|
| `0x226350` | `50 63 22` | **НЕТ** (0x22) | `mov r0,#0; pop {r4,r5,r6,r7,sl,pc}` |
| `0x1131cc` | `cc 31 11` | **ДА** | `mvn r0,#0; pop {r4,r5,r6,r7,sl,pc}` — чистый выход, без записей |
| `0x232748` | `48 27 23` | **ДА** | `b .` — зависание, доказательство PC-контроля (live-confirmed на StartMovieStream) |
| `0x3d5b68` | `68 5b 3d` | **ДА** | `str r0,[r5]; pop …` — запись `r0=-1` по адресу из `r5` (у наших примитивов `r5` тоже перезаписывается payload'ом) |

`[Статически]` Ёмкость: request-line для RCMFAdjust (`Operation`, 31 Б) = **90 байт**, для RCDShootCntSet (`Cnt`, 26 Б) = **83 байта**; при `capacity=0xfff` лимит ≈ **4086** байт → обе длины проходят с огромным запасом.
`[Статически]` **Fault-safety:** после memcpy у RCMFAdjust только `strcmp` против фиксированных строк (filler `"A"` даёт несовпадение на первом байте — без overread), у RCDShootCntSet только `strtol` (filler `"A"` → 0, без overread); оба затем попадают в общий эпилог, который `pop`-ит перезаписанный `lr` в `PC`. Это **короче и чище**, чем у StartMovieStream (там после memcpy ещё `0x1901dc/0x14b414/0x1508dc/0x1917d0`).

## 5. (e) Итог и сравнение трёх примитивов

| Примитив | Min len (3-байтный PC) | Post-memcpy путь | Статус доказанности |
|---|---|---|---|
| **RCDShootCntSet** (`Cnt`) | **26** | только `strtol` | `[Статически]` тракт/геттер/эпилог подтверждены; live нет |
| **RCMFAdjust** (`Operation`) | **31** | только `strcmp` vs fixed | `[Статически]` то же; live нет |
| **StartMovieStream** (`ViewSize`) | 35 | 4 вызова на перезаписанных буферах | **live-confirmed** (зависание/PC-контроль) |

`[Статически/План]` Для будущего живого теста (только с отдельным разрешением владельца) **RCDShootCntSet (26 Б)** — лучший кандидат: самая короткая длина, простейший post-memcpy путь; `0x1131cc` — самый безопасный target (чистый выход без записей), `0x232748` — доказательство PC-контроля (уже проверено на StartMovieStream). `StartMovieStream` остаётся единственным live-confirmed; новые примитивы статически эквивалентны, но требуют собственного подтверждения.

## 6. Критика собственного вывода

1. `[Статически]` Точные строки prefill (default Operation/Cnt) не декодированы полностью — на длину/эффект не влияют (memcpy перезаписывает буфер), но fault-safety зависит от первого байта filler vs literal.
2. `[ГИПОТЕЗА]` «strcmp mismatch на первом байте» предполагает, что литералы Operation не начинаются с `"A"`; даже если начинаются — несовпадение в пределах длины литерала, overread ограничен.
3. `[Статически]` Эпилоги `0x10158c/0x799ac/0x124548/0x1134bc` — общие thunk'и; их pop-списки сверены, но межпроцедурная эквивалентность кадра предполагается по push-списку.
4. `[Проверено на камере: нет]` Живых проверок не было; ничего не отправлялось.
5. `[Статически]` Целевые адреса проверены только на запрещённые байты; их семантика (pop-списки/записи) взята из `REA_HTTP_SAFE_TARGETS_*`, не перепроверялась полностью.

## 7. Воспроизведение

```sh
python3 evidence/rea-rcmf-rcd-bytes-first-pass.py    # exit 0 -> evidence/rea-rcmf-rcd-bytes-first-pass.json
arm-none-eabi-objdump -D --start-address=0x1562a0 --stop-address=0x156378 /tmp/m1elf/text.elf   # RCMFAdjust
arm-none-eabi-objdump -D --start-address=0x156378 --stop-address=0x156460 /tmp/m1elf/text.elf   # RCDShootCntSet
arm-none-eabi-objdump -D --start-address=0x156c0c --stop-address=0x156c18 /tmp/m1elf/text.elf   # getter
arm-none-eabi-objdump -D --start-address=0x14f594 --stop-address=0x14f5d8 /tmp/m1elf/text.elf   # dispatcher
```
