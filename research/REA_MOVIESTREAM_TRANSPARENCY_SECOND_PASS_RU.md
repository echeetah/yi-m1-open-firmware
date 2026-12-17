# REA StartMovieStream, проход 2: независимая перепроверка прозрачности и длин

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-87`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1** — 8 окон + пересчёт длин/ёмкости; Capstone только для разрешения литералов.
Камера/прибор не использовались, на камеру ничего не отправлялось.
Evidence: [`evidence/rea-moviestream-bytes-second-pass.json`](../evidence/rea-moviestream-bytes-second-pass.json), генератор [`evidence/rea-moviestream-bytes-second-pass.py`](../evidence/rea-moviestream-bytes-second-pass.py) — **14 проверок, 0 расхождений, 8 окон**.
Проход 1: [REA_MOVIESTREAM_TRANSPARENCY_FIRST_PASS_RU.md](REA_MOVIESTREAM_TRANSPARENCY_FIRST_PASS_RU.md), [`evidence/rea-moviestream-bytes-first-pass.json`](../evidence/rea-moviestream-bytes-first-pass.json).

---

## 1. Итог перепроверки (14/14, 0 расхождений)

| Проверка | Итог |
|---|---|
| Handler `0x155f88`: `push {r1,r2,r3,r4,r5,r6,r7,sl,fp,lr}`, fixed `mov r2,#5`/`mov r2,#3` + `bl 0x18dbb0`, ctx-запись `[ctx+0x3c]`, key-сканы, три sink'а (`0x1560a0/0x1560b4/0x1560c4` bl `0x156b94`; memcpy `0x1560ac/0x1560bc/0x1560cc`) | OK |
| `0x156b94`: `ldr r0,[r2,#0x14]; ldr r1,[r2,#0x18]; sub r2,r1,r0; add r1,r0,r5; mov pc,lr` — длина `end−start`, без `+1`/clamp | OK |
| Диспетчер: URI+7 → `0x14f3f8` (URL-decode in place) → `strlen 0x190130` → роутер `0x15674c` | OK |
| URL-декодер: `cmp r1,#0x25`/`%XX`→байт; `cmp r1,#0x2b; moveq r1,#0x20` (bare `+`→пробел) | OK |
| Токенизатор: конец строки `0x22`; escape-ветка `0x5c`; неизвестный escape → `mvn r0,#1` (ошибка); границы буфера | OK |
| Сравнения токенизатора в scan/escape: только `0x22`, `0x5c`, `0x00` + hex-range (`0x0a,0x06,0x04,0x41,0x61`) | OK |
| Ключи `path`/`ViewSize`/`FrameRate` (`0x1553f8/0x1561d8/0x1561e4`) | OK |
| Fixed 5/3-байтные prefill'ы копируют из нулевого rodata (zero-init, не вход) | OK |
| Арифметика кадра: ViewSize 35/36/37/40; FrameRate 38/39/40/43; числа Lead 36/39/40/43 объяснены | OK |
| Request-line: 35→169 Б, 39→177 Б, 43→185 Б, 1000→2099 Б; лимит `0xfff−9=4086` | OK |
| Согласованность с проходом 1 | OK |

## 2. Финальные ответы (a)–(e)

**(a) Тот же тракт.** `[Статически]` URL-decode `0x14f3f8` (на месте, до `strlen`) → `strlen 0x190130` → роутер `0x15674c`; `StartMovieStream` использует те же `0x156a78/0x156a98/0x1900c0` и общий `0x156b94`, отдельного парсера/нормализации нет.

**(b) Длина.** `[Статически]` `0x156b94`: `r2 = entry[+0x18] − entry[+0x14]` (unsigned, без `+1` и без clamp), `r1 = start + r5` (сырые смещения в decoded-буфер). Положительный контроль: `0x154c44` считает так же (`0x154c84 sub r2,r1,r0; 0x154c88 add r1,r0,r7`).

**(c) Байты.** `[Статически]`
* **`0x00` — НЕТ** (`%00` → NUL → `strlen` обрывает запрос до токенизации);
* **`0x22` — только как 2-й байт escape `\"`** (в копии будут `0x5c,0x22`); одиночная `0x22` завершает строку;
* **`0x5c` — только внутри валидного JSON-escape** (`\" \\ \/ \b \f \n \r \t \uXXXX`); иначе токенизатор возвращает ошибку (`0x1601c0/0x1601c4`);
* **control `0x01–0x1f`, `0x7f` — ДА** (сканер реагирует только на `0x22`, `0x5c`, NUL/конец буфера);
* **`0x80–0xff` — ДА** через `%XX`;
* `%` слать как `%25`, `+` как `%2B` (иначе декодер превратит `+` в `0x20`).

**(d) Длины и кадр.** `[Статически]` Кадр: `lr` по `sp+0x24`. Реальные sink'и:
| Sink | dst | смещение до `lr` | 3-байтный PC | 4-байтный `lr` | 1-й байт `sp+0x28` | слово `sp+0x28` |
|---|---|---|---|---|---|---|
| **ViewSize** | `sp+4` | `0x20` | **35** | 36 | 37 | **40** |
| **FrameRate** | `sp+1` | `0x23` | **38** | 39 | 40 | **43** |

`[Статически]` Хвост `0x156114 b 0x376e4`, thunk `0x376e4: mov r0,#0; pop {r1,r2,r3,r4,r5,r6,r7,sl,fp,pc}` — тот же 10-словный кадр, поэтому overwrite `lr` → PC. При 35/38 Б пишутся 3 младших байта `lr`, `sp+0x27` остаётся `0x00` → **3-байтный .text-адрес без NUL**. Числа Lead **36/39** = 4-байтный `lr`, **40/43** = слово `sp+0x28` — совпали; практический минимум — **35 (ViewSize) / 38 (FrameRate)**.

**(e) Ёмкость.** `[Статически+ГИПОТЕЗА]` При `capacity=0xfff` лимит ≈ 4086 Б; нужные длины 35–43 Б дают request-line 169–185 Б, значения до ~4 КБ тоже проходят. Достаточно с большим запасом (даже ёмкости 0x100 хватило бы).

`[Граница]` После memcpy обработчик работает с перезаписанными буферами (`0x1901dc`, `0x14b414`, `0x1508dc`, `0x1917d0`); они не NUL-терминированы — падение до `pop` статически не исключено, поэтому «чистый возврат» остаётся `[ГИПОТЕЗА]`, хотя длины/адресация подтверждены.

## 3. Критика собственного вывода

1. `[Статически]` Escape-обработчики токенизатора разобраны не полностью; вывод «`0x22` только в паре, `0x5c` только в escape» опирается на структуру сканера + ранее доказанную сырость смещений.
2. `[ГИПОТЕЗА]` Возможность «чистого» прохода после memcpy до `pop 0x376e4` — только статически; поведение парсеров на перезаписанных буферах не проверялось.
3. `[ГИПОТЕЗА]` `path`→`0xc1514b60` — глобальный буфер, размер не измерен (глобальное переполнение как класс).
4. `[ГИПОТЕЗА]` `capacity=0xfff` принят от Lead; в проходах `REA_HTTP_REQUESTLINE_*` ёмкость — runtime-конфиг, не константа.
5. `[Проверено на камере: нет]` Ничего не отправлялось.

## 4. Воспроизведение

```sh
python3 evidence/rea-moviestream-bytes-first-pass.py     # exit 0 -> evidence/rea-moviestream-bytes-first-pass.json
python3 evidence/rea-moviestream-bytes-second-pass.py    # 14/14, 0 mismatches
arm-none-eabi-objdump -D --start-address=0x155f88 --stop-address=0x156120 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x156b94 --stop-address=0x156bac /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x14f594 --stop-address=0x14f5d8 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1600e4 --stop-address=0x1601f0 /tmp/m1elf/text.elf
```
