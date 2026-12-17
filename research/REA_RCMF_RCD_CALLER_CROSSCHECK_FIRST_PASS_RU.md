# REA RCMFAdjust / RCDShootCntSet crosscheck, проход 1: таблица, ключи, длина значения, кадры

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-106`), проход 1.
Входы — только чтение `derived/trusted/{text,rodata}.decompressed` (SHA-256 сверены).
Evidence: [`evidence/rea-rcmf-rcd-caller-x-first-pass.json`](../evidence/rea-rcmf-rcd-caller-x-first-pass.json), генератор [`evidence/rea-rcmf-rcd-caller-x-first-pass.py`](../evidence/rea-rcmf-rcd-caller-x-first-pass.py) — **6 проверок, 0 расхождений, exit 0**.
Камера/прибор недоступны: всё `[Статически]` / `[Проверено на камере: нет]`.

---

## 0. Итог

`[Статически]` Таблица команд rodata `0x6b86ac` (8-байтные записи `{name_ptr, handler_ptr}`):
* #31 `StartMovieStream` (`0x6b860a`) → `0x155f88` — positive control (live-подтверждён);
* **#36 `RCMFAdjust` (`0x6b863f`) → `0x1562a0`**;
* **#37 `RCDShootCntSet` (`0x6b864a`) → `0x156378`**.

`[Статически]` Кадры: RCMFAdjust `0x1562a0: push {r1,r2,r4,r5,r6,r7,sl,lr}` (8 рег., 32 Б, saved `lr` @ `sp+0x1c`); RCDShootCntSet `0x156378: push {r1,r4,r5,r6,r7,sl,lr}` (7 рег., 28 Б, saved `lr` @ `sp+0x18`). Оба — без `sub sp`, без стекового буфера. Эпилоги успеха: `0x799b0: pop {r1,r2,r4,r5,r6,r7,sl,pc}` и `0x12454c: pop {r1,r4,r5,r6,r7,sl,pc}` — `pc` берётся из сохранённого `lr`.

`[Статически]` **Min len = 31 / 26 подтверждены арифметикой:** RCMFAdjust `memcpy(dest=sp+0)` (`0x156308: mov r0,sp`), `lr` на `sp+0x1c`, 3 байта PC → len ≥ 0x1c+3 = **31**; RCDShootCntSet `memcpy(dest=sp+1)` (`0x15638c: add r0,sp,#1`), `lr` на `sp+0x18` → len ≥ 0x17+3 = **26**.

`[Статически]` Ключи/длины: RCMFAdjust ищет ключ длиной **9** (`0x156a24: bl 0x15699c; cmpeq r2,#9`) и сравнивает с inline-строкой **`"Operation"`** по `0x1564e4` (`4f 70 65 72 61 74 69 6f 6e 00`); RCDShootCntSet ищет ключ длиной **3** (`0x1563a0: cmpeq r2,#3`), литерал `0x156518` → rodata `0x6b840f` = **`"Cnt"`**.

`[Статически]` Длина значения: getter `0x156c0c: ldr r0,[v+0x14]; ldr r1,[v+0x18]`; вызывающий делает `r2=r1−r0` = **длина JSON-значения** и `src=r0+r5`, где `r5` — база JSON (setup `0x156c70: r5=r2`). Это не внутреннее runtime-поле, а значение поля запроса.

`[Статически]` HTTP-роутер `0x15674c` (stack-таблица `0x190`, lookup `0x1601f4`) использует ту же таблицу `0x6b86ac`; positive control #31 подтверждает, что путь «HTTP → handler» реальный.

---

## 1. Таблица

| idx | name | handler |
|---:|---|---|
| 31 | StartMovieStream (0x6b860a) | 0x155f88 |
| **36** | **RCMFAdjust (0x6b863f)** | **0x1562a0** |
| **37** | **RCDShootCntSet (0x6b864a)** | **0x156378** |

## 2. Кадры и sink'и

`[Статически]` RCMFAdjust: key-loop `0x1562c0` (`bl 0x156a24`), match → `0x1562f4: add r1,r6,r4<<4; bl 0x156c0c` → `r2=r1−r0`, `r1=r0+r5`, `r0=sp`, `bl memcpy` (`0x15630c`). RCDShootCntSet: key-loop `0x15639c` (`bl 0x15699c; cmpeq r2,#3`), match → `0x1563d8/0x1563dc` getter, `0x1563ec: add r0,sp,#1`, `0x1563f0: bl memcpy`.

## 3. Границы

`[Статически]` Оба обработчика не проверяют `len` перед `memcpy`; перезапись `lr` → `pop pc` даёт PC-контроль (как StartMovieStream). `[ГИПОТЕЗА]` Байт-прозрачность значения — тот же RC JSON-тракт (нужна отдельная проверка в проходе 2); live не проверялось.

## 4. Критика

1. `[Статически]` Таблица/ключи подтверждены байтами; lookup-функция `0x1601f4` детально не разобрана (positive control по #31).
2. `[Статически]` Fault-safety между `memcpy` и `pop` не оценена в этом проходе (в pass 2).
3. `[ГИПОТЕЗА]` Достижимость значения длиной ≥26/31 из HTTP зависит от request-line capacity (default 0xfff статически; live нет).
4. `[Проверено на камере: нет]` Ничего не отправлялось.

## 5. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-rcmf-rcd-caller-x-first-pass.py   # 6 checks, 0 fails, exit 0
arm-none-eabi-objdump -D --start-address=0x1562a0 --stop-address=0x156380 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x156378 --stop-address=0x156460 /tmp/m1elf/text.elf
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
