# REA-проход 1: байт-прозрачность Operation (RCMFAdjust) и Cnt (RCDShootCntSet) — task-107

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент (`uart-debug-auditor`), team task `task-107` (task-103 не открывался). Read-only, **статика**; на камеру ничего не отправлялось. **[Проверено на камере: нет.]**

Метод: `objdump` 2.46.1 + Capstone 5.0.7 по `derived/trusted/text.decompressed` (VMA `0x2000`). Positive control — `ViewSize`/`StartMovieStream` (live-подтверждён, [STARTMOVIESTREAM_LIVE_TEST_RU.md](../research/STARTMOVIESTREAM_LIVE_TEST_RU.md)).

Evidence: [rea-rcmf-rcd-bytes-x-first-pass.json](../evidence/rea-rcmf-rcd-bytes-x-first-pass.json).

## 0. Положительный контроль и таблица команд

`[Статически]` Таблица 45 команд `0x6b86ac` ({name_ptr, handler}): **idx36 `RCMFAdjust` → `0x1562a0`**, **idx37 `RCDShootCntSet` → `0x156378`**, idx31 `StartMovieStream` → `0x155f88`. Это тот же тракт HTTP-диспетчера, что у `ViewSize` (live-подтверждён).

## (a) Тракт

`[Статически]` **Тот же общий тракт, отдельного парсера нет:** `url_decode 0x14f3f8` (caller `0x14f5ac`) → `strlen` → токенизатор `0x1600cc` (caller `0x160330`) → `entries[]`; RCMF/RCD читают entries теми же хелперами, что StartMovieStream:

* `RCMFAdjust`: ключ — **inline `"Operation"`** (`0x1564e4`; `add r1,pc,#532` в `0x1562c8`); helper `0x156a24` = `0x15699c` + `cmpeq r2,#9` ⇒ ищет entry **type 9**;
* `RCDShootCntSet`: ключ — литерал `0x156518` → rodata `0x6b840f` = **`"Cnt"`**; `0x15699c` возвращает поля entry, затем `cmpeq r2,#3` ⇒ entry **type 3**;
* длины: `0x156c0c`: `r0=[entry+0x14] (start)`, `r1=[entry+0x18] (end)`, далее `len = r1−r0` (unsigned, без +1 и без clamp), `ptr = start + r5`.

## (b) Какие байты проходят

`[Статически]` `url_decode 0x14f3f8`: `%XX` in-place (hex-конверсия без валидации), `+`→space, остановка на NUL; длины не ограничивает. Токенизатор `0x1600cc`: `0x22` закрывает JSON-строку; `0x5c` — escape-введение (escape-ветка без `strb` в буфер ⇒ `[ГИПОТЕЗА]` escape'ы пропускаются, не раскодируются); `0x00` останавливает разбор.

⇒ В значении **достижимы**: любые байты `%01..%ff` после декодирования, control-байты, high-bytes `%80..%ff`; **недостижимы**: `0x00` (`%00`→NUL→обрезка), одиночный `0x22` (закрывает строку; `%22` тоже), одиночный `0x5c` (escape-начало; пара `\\` остаётся двумя байтами). Filler: любые допустимые JSON-байты, кроме `0x00/0x22/0x5c` (лучше printable, например `A`); `%` лучше не использовать напрямую.

## (c) Длины 31/26 и payload

`[Статически]` Для точных `len` (как в task-99):

* **RCMFAdjust**: dest `sp+0`, `lr@sp+0x1c` (28). `len=31` ⇒ payload offsets **0..27 — filler (28 Б)**, offsets **28..30 — 3 адресных байта**; `sp+0x1f` остаётся `0x00` (high byte LR) → PC = `0x00xxxxxx`.
* **RCDShootCntSet**: dest `sp+1`, `lr@sp+0x18` (24). payload offset k попадает в `sp+1+k`; `len=26` ⇒ offsets **0..22 — filler (23 Б)**, offsets **23..25 — 3 адресных байта**; `sp+0x1b`=`0x00` → PC = `0x00xxxxxx`.

`[Статически]` Ограничения на 3 адресных байта: не `0x00` (невозможно), не `0x22`, не `0x5c`; для .text-адреса `0x00xxxxxx` byte2 (bits16-23) ∈ `0x20..0x43` (избегать `0x22`), byte0/byte1 — любые кроме `0x00/0x22/0x5c`.

## (d) Capacity

`[Статически]` JSON-строка с overhead ~35–40 Б + 31/26 байт значения < ~100 Б ≪ default request-line `0xfff` (~4095). Токенизатор длину значения не ограничивает (только число entries `[sp+0x1c]`). Точная проверка буфера кодом в этом проходе не локализована — граница.

## (e) Отличия от ViewSize (live)

`[Статически]` Тот же тракт `url_decode`/tokenizer/entries; те же ограничения байтов; отличие только в:

| параметр | ViewSize (StartMovieStream) | Operation (RCMFAdjust) | Cnt (RCDShootCntSet) |
|---|---|---|---|
| entry type | 8 | 9 | 3 |
| getter | `0x156b94` | `0x156c0c` | `0x156c0c` |
| dest | `sp+4` | `sp+0` | `sp+1` |
| min len (3-байтный PC) | 35 | 31 | 26 |
| доказанность | live | статика/[ГИПОТЕЗА] | статика/[ГИПОТЕЗА] |

## Границы

* `[Статически]` Сквозная связь «JSON-поле (`Operation`/`Cnt`) → entries → memcpy» подтверждена структурно тем же трактом, что ViewSize; отдельного эксперимента нет.
* `[ГИПОТЕЗА]` Escape-семантика (`0x14f6b0/0x18e764` не разобраны) и fault-safety пост-sink вызовов не доказаны.
* `[Статически]` Не любой 3-байтный адрес достижим (JSON-алфавит).
* `[Проверено на камере: нет]` RCMF/RCD live не тестировались (только ViewSize).

## Критика

1. `[Статически]` Ключи `"Operation"`/`"Cnt"` найдены в handler'ах; связь с полем JSON подтверждена через общий тракт, а не отдельным экспериментом (ViewSize — live).
2. `[ГИПОТЕЗА]` Escape не раскодируется — по отсутствию `strb`; вложенные вызовы не разобраны.
3. `[Статически]` Capacity `0xfff` из контекста, не локализована.
4. `[Проверено на камере: нет]` Живых тестов RCMF/RCD не было.
