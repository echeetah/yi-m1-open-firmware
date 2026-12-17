# REA-проход 1: RCMFAdjust `0x1562a0` и RCDShootCntSet `0x156378` — кадры и sinks

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент, team task `task-96`. Метод: capstone 5.0.7 + окна `objdump`, байтовый разбор кадров. Read-only, статика. **[Проверено на камере: нет.]**

Evidence: [`evidence/rea-rc-handlers2-first-pass.json`](../evidence/rea-rc-handlers2-first-pass.json), [`evidence/rea-rc-handlers2-second-pass.json`](../evidence/rea-rc-handlers2-second-pass.json).

---

## 1. (a) Кадры

### RCMFAdjust `0x1562a0`

[Статически] `push {r1, r2, r4, r5, r6, r7, sl, lr}` = **8 регистров = 0x20 байт, `sub sp` НЕТ**. Офсеты (по порядку push):
`r1=sp+0`, `r2=sp+4`, `r4=sp+8`, `r5=sp+0xc`, `r6=sp+0x10`, `r7=sp+0x14`, `sl=sp+0x18`, **`lr=sp+0x1c`**; `[sp+0x20]` — 1-й стековый аргумент (response-ptr: `0x156c74: ldr r7,[sp,r4]` при `r4=32`).

### RCDShootCntSet `0x156378`

[Статически] `push {r1, r4, r5, r6, r7, sl, lr}` = **7 регистров = 0x1c байт, `sub sp` НЕТ**. Офсеты:
`r1=sp+0`, `r4=sp+4`, `r5=sp+8`, `r6=sp+0xc`, `r7=sp+0x10`, `sl=sp+0x14`, **`lr=sp+0x18`**; `[sp+0x1c]` — 1-й стековый аргумент (`0x156c74: ldr r7,[sp,r4]` при `r4=28`).

[Статически] Оба содержат `bl 0x156c70` — сплит-хелпер: `r6=r3` (таблица дескрипторов), `r7=[sp+r4]` (response-ptr), `r5=r2` (база буфера), `r2=ip` (длина начальной вставки).

## 2. (b) Sinks

[Статически] Хелпер `0x156c0c`: `ldr r0,[r1,#0x14]; ldr r1,[r1,#0x18]; return` — отдаёт start/end записи таблицы (16-байтные записи, `r1 = table + idx<<4`).

### RCMFAdjust, `0x1562f4–0x15630c`

```
1562f4: add r1,r6,r4,lsl #4
1562f8: bl 0x156c0c           @ r0=entry.start, r1=entry.end
1562fc: mov r4,#1
156300: sub r2,r1,r0          @ len = end - start
156304: add r1,r0,r5          @ src = start + buffer
156308: mov r0,sp             @ dst = sp+0
15630c: bl 0x18dbb0           @ memcpy(dst=sp, src, len)  — БЕЗ clamp
```

### RCDShootCntSet, `0x1563d8–0x1563f0`

```
1563d8: add r1,r6,r4,lsl #4
1563dc: bl 0x156c0c
1563e4: sub r2,r1,r0          @ len = end - start
1563e8: add r1,r0,r5
1563ec: add r0,sp,#1          @ dst = sp+1
1563f0: bl 0x18dbb0           @ memcpy(dst=sp+1, src, len) — БЕЗ clamp
```

[Статически] Ни в одном из двух между хелпером длины и `memcpy` нет сравнения с размером кадра. Positive control: те же `0x156c0c`/`0x18dbb0` находятся и в StartMovieStream — метод даёт идентичный результат.

## 3. Критика собственного вывода (проход 1)

* Длина = `end − start` из таблицы дескрипторов; **кто и как заполняет эти поля** — не локализовано в этом проходе (как и для StartMovieStream); управляемость из HTTP-входа — [ГИПОТЕЗА].
* Точный смысл начальной 6/3-байтной вставки (`0x163544`/`0x18dbb0` с литералами `0x1564e0`/`0x156514`) — не расшифрован; влияет на NUL-барьер.
* Офсеты проверены по порядку push; сомнений нет (8 и 7 слов соответственно).
