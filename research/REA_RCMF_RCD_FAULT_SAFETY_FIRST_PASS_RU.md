# REA fault-safety RCMFAdjust / RCDShootCntSet — проход 1 (кадры, memcpy, пост-вызовы)

Дата: 2026-10-25. Роль: `confirm-body-auditor` (второй независимый агент). Read-only, офлайн, статика; **live НЕ выполнялось**. Задание: (a) RCMFAdjust `0x1562a0` — что после memcpy `0x15630c` (`0x156310/318/320/33c/350/35c/360`); (b) RCDShootCntSet `0x156378` — после memcpy `0x1563f4` (`0x191a74` — точная семантика, `str r0,[sl]`, `stm r7,{36,sl}`, `b 0x124548`); (c) какие вызовы читают перезаписанный буфер до `pop`, может ли быть fault; (d) сравнить с StartMovieStream; (e) вывод.
Вход: `derived/trusted/text.decompressed` (SHA `d4473ea2…df65`). **Прибор не подключён: всё `[Статически]`; `[Проверено на камере: нет]`.**
Evidence: [`evidence/rea-rcmf-rcd-fault-first-pass.json`](../evidence/rea-rcmf-rcd-fault-first-pass.json), [`...second-pass.json`](../evidence/rea-rcmf-rcd-fault-second-pass.json), генератор [`evidence/rea-rcmf-rcd-fault-gen.py`](../evidence/rea-rcmf-rcd-fault-gen.py).

---

## 0. Итог прохода 1

`[Статически]` Оба обработчика — **стековые кадры без `sub sp`, `memcpy(dst=sp/sp+1, len=значение поля)` без clamp, эпилоги `pop {...,pc}` берут `pc` из перезаписанного `lr`**:
* **RCMFAdjust `0x1562a0`**: `push {r1,r2,r4,r5,r6,r7,sl,lr}` = 8 рег = `0x20` Б; `lr=sp+0x1c`. memcpy `0x15630c`: dst `sp+0`, len = `end−start` поля (`0x156c0c`), src = `start+r5`. После — **только 4×`strcmp` с короткими инлайн-строками** `"NearF"` (`0x1564f0`), `"NearS"` (`0x1564f8`), `"FarF"` (`0x156500`), `"FarS"` (`0x156508`); выходы: `0x156360 stm r7,{35,ptr,4}; b 0x799ac` или `0x15635c b 0x10158c`. Оба эпилога `pop {r1,r2,r4,r5,r6,r7,sl,pc}` → `pc` из `sp+0x1c`.
* **RCDShootCntSet `0x156378`**: `push {r1,r4,r5,r6,r7,sl,lr}` = 7 рег = `0x1c` Б; `lr=sp+0x18`. Сначала фикс-memcpy `0x156390`: 3 байта из `0x6b8413` (=`00 00 00`) в `sp+1`; затем реальный memcpy `0x1563f0`: dst `sp+1`, len = `end−start` поля `"Cnt"` (ключ `0x6b840f`). После — `0x1563f4 atoi(sp+1)` = `0x191a74: mov r2,#10; mov r1,#0; b 0x1917d0` (strtol база 10); `str r0,[sl]` (`sl=0xc1514b98`); `stm r7,{36,sl}`; `b 0x124548` (`pop {r1,r4,r5,r6,r7,sl,pc}` → `pc` из `sp+0x18`); not-found-путь `b 0x1134bc` (тот же pop-list).
* **NUL в high byte lr при точных len=31/26 гарантирован:** memcpy не доходит до 4-го байта lr (`sp+0x1f` / `sp+0x1b`), а исходный сохранённый lr — адрес возврата в `.text` (`0x0015xxxx`/`0x0016xxxx`), старший байт `0x00`.
* `r7` (message ptr) = 5-й стек-аргумент, считывается в `0x156c70` **до** переполнения (`rd [sp+0x20]` / `[sp+0x1c]`) и при len=31/26 **не перезаписывается** (запись доходит до `sp+30`/`sp+26`) ⇒ `stm r7` идёт по валидному указателю.

---

## 1. (a) RCMFAdjust `0x1562a0` по байтам

`[Статически]`
```
1562a0  push {r1,r2,r4,r5,r6,r7,sl,lr}   ; 8 рег = 0x20; lr=sp+0x1c
1562a4  mov r4,#0x20
1562a8  mov ip,#6
1562ac  bl 0x156c70   ; r6=arg3, r7=[sp+0x20]=5-й арг (msg ptr), r5=arg2, r2=6, sl=arg0
1562b0  ldr r1,=0x6b8409; bl 0x163544      ; ключ "Operation" (проверка запроса)
1562b8..1562e0  цикл по полям (0x156a24/0x156aec + strcmp c "Operation")
1562f4  add r1,r6,r4,lsl#4; bl 0x156c0c    ; start/end поля Operation
156300  sub r2,r1,r0 (len); 156304 add r1,r0,r5 (src); 156308 r0=sp
15630c  bl 0x18dbb0                        ; memcpy(sp, value, len) — БЕЗ clamp
156310  add r1,pc,#472                     ; -> 0x1564f0 "NearF"
156318  bl 0x29e98                          ; = bl 0x1901dc (strcmp)
156320  add r1,pc,#116,30                   ; -> 0x1564f8 "NearS"
156328  bl 0x1901dc
156338  add r1,pc,#112,30                   ; -> 0x156500 "FarF"; r4=3
156340  bl 0x29e98
15634c  add r1,pc,#436                      ; -> 0x156508 "FarS"; r4=2
156354  bl 0x29e98
15635c  b 0x10158c                          ; fallback: mvn r0,#0; pop {r1,r2,r4,r5,r6,r7,sl,pc}
156360  ldr r2,=0xc1514b90; str r4,[r2,#4]! ; [0xc1514b94]=r4; r2=0xc1514b94
156368  mov r1,#35; mov r3,#4
156370  stm r7,{r1,r2,r3}                   ; message {35, 0xc1514b94, 4}
156374  b 0x799ac                          ; mov r0,#0; pop {r1,r2,r4,r5,r6,r7,sl,pc}
```
`[Статически]` `0x1901dc` — байтовый `strcmp`: `ldrb r2,[r0],#1; ldrb r3,[r1],#1; cmp r2,#1; cmpcs r2,r3; subne r0,r2,r3; msrne pc,lr` — останавливается на **первом различии**; для строк `"NearF"/"NearS"/"FarF"/"FarS"` (5 симв. + NUL) чтение перезаписанного буфера ограничено ~6 байтами и не зависит от наличия NUL в самом буфере.

---

## 2. (b) RCDShootCntSet `0x156378` по байтам

`[Статически]`
```
156378  push {r1,r4,r5,r6,r7,sl,lr}       ; 7 рег = 0x1c; lr=sp+0x18
15637c  mov r4,#0x1c; mov ip,#3
156384  bl 0x156c70                        ; r7=[sp+0x1c]=5-й арг (msg ptr), sl=arg0, r5=arg2, r2=3
156388  ldr r1,=0x6b8413; add r0,sp,#1
156390  bl memcpy                          ; ФИКС: 3 байта 0x00 (zero-fill) в sp+1
15639c..1563d0  цикл по полям, ключ "Cnt" (0x156518→0x6b840f)
1563d8  add r1,r6,r4,lsl#4; bl 0x156c0c    ; start/end поля Cnt
1563e0  ldr sl,=0xc1514b98
1563e4  sub r2,r1,r0 (len); 1563e8 add r1,r0,r5 (src)
1563ec  add r0,sp,#1
1563f0  bl 0x18dbb0                        ; memcpy(sp+1, value, len) — БЕЗ clamp
1563f4  add r0,sp,#1
1563f8  bl 0x191a74                        ; = mov r2,#10; mov r1,#0; b 0x1917d0 (strtol, база 10)
1563fc  str r0,[sl]                        ; [0xc1514b98]=atoi(value)
156400  mov r0,#36
156404  stm r7,{r0,sl}                     ; message {36, 0xc1514b98}
156408  b 0x124548                         ; mov r0,#0; pop {r1,r4,r5,r6,r7,sl,pc}
1563d4  b 0x1134bc                         ; not-found: mvn r0,#0; pop {r1,r4,r5,r6,r7,sl,pc}
```
`[Статически]` `0x1917d0` — реализация `strtol(ptr, endptr=0, base=10)`: `push {r4,r5,r6,r7,sl,fp,lr}`; пропуск пробелов/знака (`0x19190c`), определения базы, затем цикл цифр; останавливается на первой не-цифре (или NUL). Читает только с `sp+1` вперёд.

---

## 3. Positive control

`[Статически]` Строки/вызовы найдены тем же методом: инлайн-строка `"Operation"` в `.text` `0x1564e4`; `"NearF"` `0x1564f0`, `"NearS"` `0x1564f8`, `"FarF"` `0x156500`, `"FarS"` `0x156508` (в литеральном регионе `.text`, NUL-терминированы); ключ `"Cnt"` в rodata `0x6b840f`; фикс-источник `0x6b8413` = `00 00 00`; глобалы `0xc1514b90`/`0xc1514b98`; `strcmp` `0x1901dc`, `strtol` `0x1917d0`, `0x29e98` = thunk к `0x1901dc`. Всё согласуется с прошлыми проходами.

---

## 4. Границы

1. `[ГРАНИЦА]` Прямые callers обоих handler'ов (через 45-таблицу `0x6b86ac`, entries 36/37) не прослежены до байт в этом проходе — пройдена fault-safety внутри handler'ов (аналог задачи (c)); доказательность caller'ов — отдельный шаг.
2. `[ГРАНИЦА]` Байт-прозрачность значений `Operation`/`Cnt` по тракту `url_decode/0x1600cc` — не перепроверялась в этом проходе.
3. `[ГРАНИЦА]` Что делает диспетчер после возврата (с мусорными r1/r2/…/sl из перезаписанных слов) — не проверено; влияет на «полезность» PC-примитива, но не на fault-safety самого возврата.
4. `[Проверено на камере: нет]` — только статика; live не выполнялось.

## 5. Критика собственного вывода

1. «Только strcmp/strtol» — по дизассемблированию до `b`-эпилогов; полный динамический путь не исполнялся.
2. Формула minlen (31/26) — арифметика по push-байтам (`e92d44f6`/`e92d44f2`), проверена по reglist.
3. Строки `"NearF"/"NearS"/"FarF"/"FarS"` — прочитаны из `.text`, но их семантика (какие значения выбирает MFAdjust) не является частью вопроса.
4. `[Проверено на камере: нет]`.

## 6. Воспроизведение

```sh
arm-none-eabi-objdump -D --start-address=0x1562a0 --stop-address=0x156380 /tmp/m1elf/text.elf  # RCMFAdjust
arm-none-eabi-objdump -D --start-address=0x156378 --stop-address=0x156430 /tmp/m1elf/text.elf  # RCDShootCntSet
arm-none-eabi-objdump -D --start-address=0x799ac --stop-address=0x799b4 /tmp/m1elf/text.elf    # pop epilogue
arm-none-eabi-objdump -D --start-address=0x10158c --stop-address=0x101594 /tmp/m1elf/text.elf  # fallback pop
arm-none-eabi-objdump -D --start-address=0x124548 --stop-address=0x124550 /tmp/m1elf/text.elf  # pop epilogue
arm-none-eabi-objdump -D --start-address=0x1901dc --stop-address=0x1901f4 /tmp/m1elf/text.elf  # strcmp
arm-none-eabi-objdump -D --start-address=0x1917d0 --stop-address=0x191850 /tmp/m1elf/text.elf  # strtol
python3 evidence/rea-rcmf-rcd-fault-gen.py
```
