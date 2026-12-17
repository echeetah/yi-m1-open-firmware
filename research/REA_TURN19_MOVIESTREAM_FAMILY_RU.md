# REA-проход (turn 19): RCMFAdjust/RCDShootCntSet — caller, ключи, прозрачность, fault-safety, каталог

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый агент (turn 19).
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed` (SHA: text `d4473ea2…`, rodata `128e19ea…`, data `0938ef22…`). Камера/прибор не использовались, на камеру ничего не отправлялось; `derived/trusted/*` не изменялись.
Все выводы `[Статически]`; `[Проверено на камере: нет]` (кроме ссылок на ранее выполненный live-тест StartMovieStream).

Отчёты: [REA_RCMFADJUST_CALLER_FIRST_PASS_RU.md](REA_RCMFADJUST_CALLER_FIRST_PASS_RU.md) + [SECOND_PASS](REA_RCMFADJUST_CALLER_SECOND_PASS_RU.md); [REA_RCDSHOOTCNT_CALLER_FIRST_PASS_RU.md](REA_RCDSHOOTCNT_CALLER_FIRST_PASS_RU.md) + [SECOND_PASS](REA_RCDSHOOTCNT_CALLER_SECOND_PASS_RU.md); [REA_RCMF_RCD_TRANSPARENCY_FIRST_PASS_RU.md](REA_RCMF_RCD_TRANSPARENCY_FIRST_PASS_RU.md) + [SECOND_PASS](REA_RCMF_RCD_TRANSPARENCY_SECOND_PASS_RU.md) + [кросс-проверка](REA_RCMF_RCD_TRANSPARENCY_CROSSCHECK_SECOND_PASS_RU.md); [REA_RCMF_RCD_FAULT_SAFETY_FIRST_PASS_RU.md](REA_RCMF_RCD_FAULT_SAFETY_FIRST_PASS_RU.md) + [SECOND_PASS](REA_RCMF_RCD_FAULT_SAFETY_SECOND_PASS_RU.md); [REA_TURN19_SAFE_TARGETS_FIRST_PASS_RU.md](REA_TURN19_SAFE_TARGETS_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN19_SAFE_TARGETS_SECOND_PASS_RU.md) + [кросс-проверка](REA_TURN19_SAFE_TARGETS_CROSSCHECK_SECOND_PASS_RU.md); [REA_RCMF_RCD_CALLER_CROSSCHECK_FIRST_PASS_RU.md](REA_RCMF_RCD_CALLER_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_RCMF_RCD_CALLER_CROSSCHECK_SECOND_PASS_RU.md).

---

## 1. Caller'ы и ключи — подтверждены (длина из JSON-значения)

`[Статически]` Таблица 45 HTTP-команд `0x6b86ac`, записи 8 Б `{name_ptr, handler_ptr}`:
- **#31 `StartMovieStream`** (`0x6b860a`) → `0x155f88` — positive control (live);
- **#36 `RCMFAdjust`** (`0x6b863f`) → **`0x1562a0`**;
- **#37 `RCDShootCntSet`** (`0x6b864a`) → **`0x156378`**.

**RCMFAdjust** `0x1562a0`: цикл `0x1562c0 bl 0x156a24` (getter: `0x15699c` → `0x156988`, для entry `type==3` берёт `start=[e+4]`, `len=[e+8]−[e+4]`); `0x1562c0…0x1562c4` фильтр **длины ключа == 9**; `0x1562c8 add r1,pc,#532` → inline-строка **`"Operation"`** (`0x1564e4`, байты `4f 70 65 72 61 74 69 6f 6e 00`); `strcmp/memcmp 0x1900c0`; при совпадении `r4` = индекс. Далее `0x1562f4 add r1,r6,r4,lsl#4`; `bl 0x156c0c` = `ldr r0,[v+0x14]; ldr r1,[v+0x18]` — это **start/end СЛЕДУЮЩЕЙ 16-Б записи**, т.е. **значения** поля `Operation`; `0x156300 sub r2,r1,r0` = `end−start` = длина JSON-строки значения; `0x156304 add r1,r0,r5` (r5 = база decoded-JSON); `0x156308 mov r0,sp`; `0x15630c bl memcpy` **без clamp**.
**RCDShootCntSet** `0x156378`: `0x15639c bl 0x15699c`; `0x1563a0 cmpeq r2,#3` — фильтр **длины ключа == 3**; `0x1563a8 ldr r1,[0x156518]=0x6b840f` → **`"Cnt"`** (`43 6e 74 00`); `strcmp 0x1900c0`; `0x1563d8 add r1,r6,r4,lsl#4`; `bl 0x156c0c`; `sub r2` = len; `add r1,r0,r5`; `0x1563ec add r0,sp,#1`; `bl memcpy` без clamp.
**Вывод:** `[Статически]` длина `end−start` для обоих берётся из **JSON-значения поля** (`Operation`/`Cnt`), а не из внутреннего runtime-поля; записи `entries[]` заполняет тот же токенизатор `0x1600cc`; HTTP-путь стандартный: `?data={"command":"RCMFAdjust","Operation":"…"}` / `…"Cnt":"…"` → `url_decode 0x14f3f8` → router `0x15674c` (вызов из `0x14f5c8`) → запись таблицы → handler. Positive control: StartMovieStream/ViewSize — та же семантика, live-подтверждена.
`[ГРАНИЦА]` Точная цепочка «токенизатор → база r5» (указатели vs смещения) в деталях не закрыта; на вывод о длине не влияет. Практическое замечание: значение = **следующая запись** после ключа, поэтому в payload после `Operation`/`Cnt` полезно оставить ещё одно поле (страховка от «последнего поля»).

## 2. Байт-прозрачность — тот же тракт, что ViewSize

`[Статически]` `?data=` → `url_decode 0x14f3f8` (in-place; `%XX` без валидации hex; `+`→space; stop на NUL) → `strlen 0x190130` → tokenizer `0x1600cc` → `entries[]` → getter. Отдельного парсера нет.
Проходят: **все `0x01–0xff`, кроме `0x00`**; `0x22` — только как 2-й байт escape `\"`; `0x5c` — только в валидном JSON-escape; control `0x01–0x1f`/`0x7f` и high `0x80–0xff` — через `%XX`; `%` слать `%25`, `+` — `%2B`.
Длины достижимы: RCMFAdjust — **31 Б** (filler 28 + 3 адресных), RCDShootCntSet — **26 Б** (filler 23 + 3 адресных); request-line с overhead ~90/83 Б ≪ лимита `0xfff−9 ≈ 4086`.
Filler `'A'` (0x41) чист от `0x00/0x22/0x5c`; адресные 3 байта — без `0x00/0x22/0x5c` (для `.text` старший байт адреса `0x00` не пишется — остаётся исходным).

## 3. Fault-safety между memcpy и pop — «чистый возврат возможен»

`[Статически]` **RCMFAdjust:** после memcpy `0x15630c` — только 4×`strcmp` с короткими инлайн-строками `"NearF"` (`0x1564f0`), `"NearS"` (`0x1564f8`), `"FarF"` (`0x156500`), `"FarS"` (`0x156508`) через `0x29e98 → 0x1901dc`. `strcmp` останавливается на первом различии или литеральном NUL; сравнение читает из перезаписанного буфера **≤6 байт**, NUL в буфере не обязателен (filler `'A'` даёт mismatch сразу). Выходы: `0x156370 stm r7,{35,0xc1514b94,4}; b 0x799ac` или `0x15635c b 0x10158c`; **оба** эпилога — `pop {r1,r2,r4,r5,r6,r7,sl,pc}`, `pc` из `sp+0x1c`.
**RCDShootCntSet:** после memcpy `0x1563f0` — `0x1563f8 bl 0x191a74` = `mov r2,#10; mov r1,#0; b 0x1917d0` — это **`strtol(str,0,10)`** (не atoi); останавливается на первой не-цифре; при точном len=26 в `sp+0x1b` гарантирован `0x00` (4-й байт lr не записан), даже если все 26 байт — цифры. Затем `str r0,[sl]`, `stm r7,{36,sl}`, `b 0x124548` (`pop {r1,r4,r5,r6,r7,sl,pc}`, `pc` из `sp+0x18`); not-found `b 0x1134bc` (тот же pop-list).
**Гарантия high byte lr:** при точных len=31/26 memcpy **не доходит** до 4-го байта saved lr (`sp+0x1f`/`sp+0x1b`); исходный saved lr = адрес возврата в `.text` (`0x0015xxxx`), старший байт `0x00` — сохраняется ⇒ PC = `0x00xxxxxx`.
**Сравнение с StartMovieStream:** у него после memcpy цепочка `0x1901dc` (strcmp) + `0x14b414/0x1508dc/0x1917d0` на `sp+4`/`sp+1`; NUL в `sp+0x27` при len=35/38 тоже гарантирован; fault-safety сопоставима. У новых двух пост-путь **короче и проще** (только strcmp/strtol) ⇒ fault-риск не выше. **Вывод:** `[Статически]` оба — «чистый возврат возможен»: 3 младших байта lr перезаписаны, старший `0x00` сохранён, пост-вызовы bounded, эпилоги shared-pop берут PC из перезаписанного lr; fault до pop не обязателен.
`[ГРАНИЦА]` Поведение диспетчера после возврата (мусорные r1/r2/r4…/sl из filler) не проверено; runtime-вызовы не измерены.

## 4. Обновлённый каталог целей (3 младших байта, без `0x00/0x22/0x5c`)

`[Статически]` Все кандидаты — `fe ff ff ea` = `b .` в `.text`, 4-выровнены:

| # | адрес | low3 (LE) | ASCII | min len SMS / RCMF / RCD |
|---|---|---|---|---|
| 1 | **`0x232748`** | `48 27 23` | `H'#` | 35 / 31 / 26 |
| 2 | **`0x323c78`** | `78 3c 32` | `x<2` | 35 / 31 / 26 |
| 3 | `0x2334d4` | `d4 34 23` | `(0xd4)4#` (`%D4`) | 35 / 31 / 26 |
| 4 | `0x2334f4` | `f4 34 23` | `(0xf4)4#` (`%F4`) | 35 / 31 / 26 |

**Отвергнуто:** `0x226350` (`50 63 22`) — содержит `0x22` (**исправление прошлой ошибки каталога**); `pop {…pc}`-гаджеты (`0x1131cc` и т.п.) — `pop` берёт pc из saved r6 (`sp+0x14`), валидный `.text` требует high byte `0x00`=NUL — заблокировано; `mov r0,#0; bx lr` (например `0x1062a4`) — байты проходят, но `lr` в момент прыжка = адрес возврата последнего `bl`, т.е. возврат в середину handler'а с испорченным кадром (не «чистый выход»); поэтому каталог ограничен `b .`-целями (детерминированный hang HTTP-потока без записей в память/MMIO).
**Точные payload-раскладки** (value соответствующего поля):
- **RCMFAdjust**, field `Operation`, **ровно 31 Б**: 28×`'A'` + `28 27 23` (для `0x232748`), затем страховочное поле;
- **RCDShootCntSet**, field `Cnt`, **ровно 26 Б**: 23×`'A'` + `48 27 23`, затем страховочное поле;
- StartMovieStream, field `ViewSize`, ровно 35 Б: 32×`'A'` + `48 27 23` (+`FrameRate` короткий).
Порядок полей: `{"command":"RCMFAdjust","Operation":"<31>","x":"y"}` / `{"command":"RCDShootCntSet","Cnt":"<26>","x":"y"}` (лишнее поле — страховка, чтобы значение не оказалось последней записью; имя `command` — как в рабочем клиенте/диспетчере, length 7).

## 5. Рекомендация: какой из трёх лучше для будущего теста

`[Статически + live]`
- **StartMovieStream (35 Б)** — **единственный live-подтверждённый** PC-контроль на этой камере (payload `ViewSize` len=35, цель `0x232748` → HTTP завис, камера/сеть живы, ручной power cycle); caller/прозрачность/fault-safety доказаны максимально. Минусы: длина 35, filler 32, side-effects movie stream (`0x14b414/0x1917d0`) до переполнения.
- **RCDShootCntSet (26 Б)** — самый короткий, простейший пост-путь (только `strtol`), обе ветки ведут к `pop {…,pc}`; статика подтверждена, live нет.
- **RCMFAdjust (31 Б)** — компромисс: 4×strcmp bounded, обе ветки к pop; без преимуществ ни по длине, ни по доказанности.
**Вывод:** если приоритет — **минимум неизвестных**, для будущего теста логичнее `StartMovieStream` (уже проверен живьём, поведение известно). Если приоритет — **минимальная длина/минимум payload**, лучший кандидат — `RCDShootCntSet` (26 Б, filler 23). RCMFAdjust — резерв. Решение о любом живом тесте — отдельно с владельцем; в этом проходе ничего не отправлялось.

## 6. Критика собственного вывода

1. Ключи/длины подтверждены байтами (три независимых прохода), но полная цепочка «токенизатор → база r5» в деталях не закрыта; на вывод о длине не влияет.
2. Fault-safety «чистый возврат» — по bounded-чтениям (strcmp/strtol) и гарантии high byte lr; поведение диспетчера после возврата с мусорными регистрами не проверено — `[ГРАНИЦА]`.
3. Каталог ограничен `b .`-целями; иные классы (bx lr/pop) отклонены по байтам или по семантике возврата; не любой 3-байтный адрес достижим (запрет `0x00/0x22/0x5c`).
4. RCMF/RCD **не подтверждены живым тестом** — все выводы по ним `[Статически]`; StartMovieStream — единственный live-confirmed.
5. `[Проверено на камере: нет]`; `derived/trusted/*` не изменялись; на камеру ничего не отправлялось; патчи не предлагались.
