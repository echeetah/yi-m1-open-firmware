# REA-проход 2: Operation/Cnt — независимая верификация прозрачности (task-107)

Дата: 2026-10-25, Europe/Belgrade. Второй проход `task-107` (task-103 не открывался). Read-only, статика. **[Проверено на камере: нет.]**

Evidence: [rea-rcmf-rcd-bytes-x-second-pass.json](../evidence/rea-rcmf-rcd-bytes-x-second-pass.json); проход 1: [rea-rcmf-rcd-bytes-x-first-pass.json](../evidence/rea-rcmf-rcd-bytes-x-first-pass.json).

## 1. Ключи и типы entries — байтовое подтверждение

`[Статически]`

* RCMFAdjust: `add r1,pc,#532` в `0x1562c8` → target `0x1564e4`, байты `Operation\0` — ключ **`"Operation"`**; helper `0x156a24: push {lr}; bl 0x15699c; cmpeq r2,#9; pop {pc}` ⇒ принимается entry **type 9**.
* RCDShootCntSet: литералы `0x156518 → 0x6b840f` (rodata `Cnt\0`) и `0x156514 → 0x6b8413` (пустая default-строка); `0x15639c: bl 0x15699c; cmpeq r2,#3` ⇒ entry **type 3**.
* Getter `0x156c0c`: `e5910014 (ldr r0,[r1,#0x14]); e5911018 (ldr r1,[r1,#0x18]); bx lr` — start/end, длина считается вызывающим (`0x156300/0x1563e4: sub r2,r1,r0`).

## 2. Тракт и байты

`[Статически]` Тот же общий тракт, что ViewSize: `url_decode 0x14f3f8` (caller `0x14f5ac`) → `strlen` → tokenizer `0x1600cc` (caller `0x160330`) → `entries[]`. Отдельного парсера у RCMF/RCD нет.

`[Статически]` Достижимы: все байты через `%XX` (включая control/high), кроме:

* `0x00` — `%00` → NUL → обрезка `strlen`;
* `0x22` — закрывает JSON-строку (и `%22` после decode);
* `0x5c` — escape-начало; одиночный недостижим (escape-ветка без `strb` ⇒ `[ГИПОТЕЗА]` байты остаются raw-парой).

Filler — любые допустимые JSON-байты, кроме `0x00/0x22/0x5c`; `%` напрямую не использовать.

## 3. Payload-раскладка для 31/26

`[Статически]` Для точных длин (сохраняет старший байт LR = `0x00`):

* **RCMFAdjust, len=31**: dest `sp+0`; payload offsets `0..27` = 28 filler-байт, offsets `28..30` = 3 адресных байта; `sp+0x1f` остаётся `0x00` ⇒ PC=`0x00xxxxxx`.
* **RCDShootCntSet, len=26**: dest `sp+1`; payload offset k → `sp+1+k`; offsets `0..22` = 23 filler-байта, offsets `23..25` = 3 адресных байта; `sp+0x1b`=`0x00` ⇒ PC=`0x00xxxxxx`.

`[Статически]` Адресные байты не должны быть `0x00` (невозможно), `0x22`, `0x5c`; для `.text` `0x00xxxxxx` byte2 ∈ `0x20..0x43`, избегать `0x22`.

## 4. Capacity

`[Статически]` JSON overhead + значение: `{"command":"RCMFAdjust","Operation":"..."}` ≈ 60–70 Б; `{"command":"RCDShootCntSet","Cnt":"..."}` ≈ 55–65 Б — многократно меньше default `0xfff` (~4095). Токенизатор длину значения не ограничивает. Точная проверка буфера кодом не локализована — граница.

## 5. Отличия от ViewSize и итог

`[Статически]` Тракт, url_decode/tokenizer и ограничения байтов идентичны ViewSize; отличия — key/type/getter/dest/min len:

| | ViewSize | Operation | Cnt |
|---|---|---|---|
| type | 8 | 9 | 3 |
| getter | `0x156b94` | `0x156c0c` | `0x156c0c` |
| dest | `sp+4` | `sp+0` | `sp+1` |
| min len 3-byte PC | 35 | 31 | 26 |
| статус | live | статика/[ГИПОТЕЗА] | статика/[ГИПОТЕЗА] |

`[Статически]` **Прозрачность Operation/Cnt подтверждена на том же уровне, что ViewSize (структурно), но без live-теста:** те же url_decode/токенизатор/entries; длины 31/26 достижимы; filler и 3 адресных байта ограничены только JSON-алфавитом.

## 6. Границы

* `[Статически]` Сквозная связь JSON-поле → entries → memcpy подтверждена общим трактом (ViewSize live), отдельного эксперимента для RCMF/RCD нет.
* `[ГИПОТЕЗА]` Escape-семантика и fault-safety пост-sink вызовов не доказаны; word-strcmp может читать за NUL в пределах стека.
* `[Статически]` Capacity `0xfff` и отсутствие clamp в transport не локализованы кодом в этом проходе.
* `[Проверено на камере: нет]` RCMF/RCD live не тестировались.

## 7. Критика

1. `[Статически]` Связь «`Operation`/`Cnt` → длина» держится на общем тракте и структурном совпадении с ViewSize; независимого live-подтверждения нет.
2. `[ГИПОТЕЗА]` Escape не раскодируется — по отсутствию `strb`; вложенные вызовы `0x14f6b0/0x18e764` не разобраны.
3. `[Статически]` Не любой 3-байтный адрес достижим (JSON-ограничения).
4. `[Проверено на камере: нет]` Живых тестов RCMF/RCD не было.
