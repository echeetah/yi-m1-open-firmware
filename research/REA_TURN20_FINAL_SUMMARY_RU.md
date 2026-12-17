# REA-проход (turn 20): эпилоги, поведение целей и итоговая сводная таблица трёх PC-примитивов

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый агент (turn 20).
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed` (SHA: text `d4473ea2…`, rodata `128e19ea…`, data `0938ef22…`). Камера/прибор не использовались, на камеру ничего не отправлялось; `derived/trusted/*` не изменялись.
Все выводы `[Статически]`; `[Проверено на камере: нет]` (кроме ссылок на ранее выполненный live-тест StartMovieStream).

Отчёты: [REA_TURN20_EPILOGUES_FIRST_PASS_RU.md](REA_TURN20_EPILOGUES_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN20_EPILOGUES_SECOND_PASS_RU.md) + [кросс-проверка](REA_TURN20_EPILOGUES_CROSSCHECK_SECOND_PASS_RU.md); [REA_TURN20_TARGET_NEIGHBORHOOD_FIRST_PASS_RU.md](REA_TURN20_TARGET_NEIGHBORHOOD_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN20_TARGET_NEIGHBORHOOD_SECOND_PASS_RU.md) + [кросс-проверка](REA_TURN20_TARGETS_CROSSCHECK_SECOND_PASS_RU.md); [REA_TURN20_SUMMARY_TABLE_FIRST_PASS_RU.md](REA_TURN20_SUMMARY_TABLE_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN20_SUMMARY_TABLE_SECOND_PASS_RU.md) + [кросс-проверка](REA_TURN20_SUMMARY_CROSSCHECK_SECOND_PASS_RU.md); [REA_TURN20_PAYLOADS_CROSSCHECK_FIRST_PASS_RU.md](REA_TURN20_PAYLOADS_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN20_PAYLOADS_CROSSCHECK_SECOND_PASS_RU.md); [REA_TURN20_TARGET_RECO_FIRST_PASS_RU.md](REA_TURN20_TARGET_RECO_FIRST_PASS_RU.md) + [SECOND_PASS](REA_TURN20_TARGET_RECO_SECOND_PASS_RU.md).

---

## 1. Эпилоги: r0 никогда не входит в pop-список

`[Статически]` Проверено байтами **тремя независимыми проходами**:

| эпилог | байты | инструкции | pop-список (reglist) |
|---|---|---|---|
| `0x376e4` (SMS) | `e3a00000; e8bd8cfe` | `mov r0,#0; pop …` | `{r1,r2,r3,r4,r5,r6,r7,sl,fp,pc}` (`0x8cfe`) |
| `0x10158c` (RCMF error) | `e3e00000; e8bd84f6` | `mvn r0,#0; pop …` | `{r1,r2,r4,r5,r6,r7,sl,pc}` (`0x84f6`) |
| `0x799ac` (RCMF success) | `e3a00000; e8bd84f6` | `mov r0,#0; pop …` | `{r1,r2,r4,r5,r6,r7,sl,pc}` |
| `0x124548` (RCD success) | `e3a00000; e8bd84f2` | `mov r0,#0; pop …` | `{r1,r4,r5,r6,r7,sl,pc}` (`0x84f2`) |
| `0x1134bc` (RCD error) | `e3e00000; e8bd84f2` | `mvn r0,#0; pop …` | `{r1,r4,r5,r6,r7,sl,pc}` |

⇒ **`r0` не входит ни в один pop-список** — он всегда выставляется явно (`0` или `0xFFFFFFFF`) перед pop; payload'ом не контролируется. `lr` в pop-списках нет (pc берётся из сохранённого lr); остальные восстановленные регистры (`r1/r2/r4/r5/r6/r7/sl/fp`) = filler-байты payload'а, а `r0` легитимен.

## 2. Семантика целей и почему каталог ограничен `b .`

`[Статически]` Все четыре цели каталога (`0x232748`, `0x323c78`, `0x2334d4`, `0x2334f4`) — `ea ff ff fe` = **`b .`** (самоцикленная ветвь). В `.text` найдено **55** таких сайтов; все 4 — члены. `b .` **не читает/не пишет регистры, не обращается к памяти/MMIO, не вызывает код** ⇒ гарантированный hang и отсутствие fault от мусорных регистров.
**Следующая инструкция при `b .` не выполняется.** Если гипотетически прыгнуть на `b .+4`: первая инструкция обычно регистронезависима (`ldr rX,[pc…]`/`push {lr}`), но **дальше сразу идут записи в память/вызовы** (`0x23274c ldr r6,[pc]→ldr r0,[r6]→stm sp→bl→str [r6]`; `0x323c7c ldr r4,[pc]→str r1,[r4]…`; `0x2334d8 push {lr}→ldr r1,[pc]→bl 0x198d64`; после `0x2334f4` — **литеральные данные**, не код) ⇒ небезопасно.
**Вывод:** причина ограничения каталога — после `pop` регистры `r1..r7/sl(/fp)` восстановлены из filler и не валидны; единственный класс целей, гарантированно их не использующий, — `b .`. Live-тест `0x232748` это подтвердил: **зависание HTTP, камера/сеть живы, ручной power cycle**.

## 3. Окрестности каталога: каталог корректен, но неполон; «lusher»-целей нет

`[Статически]` В окнах ±0x400 вокруг кандидатов найдено **8** `b .`-сайтов, все с чистыми 3 младшими байтами: `0x232748` (`48 27 23`), `0x232788` (`88 27 23`), `0x232798` (`98 27 23`), `0x2334d4` (`d4 34 23`), `0x2334f4` (`f4 34 23`), `0x323c78` (`78 3c 32`), `0x323c98` (`98 3c 32`), `0x323ca8` (`a8 3c 32`). Все эквивалентны по поведению; новые 4 требуют `%XX` для одного байта и не дают преимуществ; текущие #1/#2 (полностью печатные `H'#`/`x<2`) — оптимальны.
**Отвергнуто:** `bx lr` (21 рядом, напр. `0x232438`) — `lr` не восстанавливается pop-списком, `bx lr` уводит на неконтролируемый return-адрес helper'а с испорченным стеком; `nop` (`0x323ac0`) — fallthrough в `0x323ac4 ldr`; `0x226350` — `0x22` в low3; `nop;b.` — в образе 0 (байтовый `mov r0,r0` 664 раза, но ни один не стоит перед `b .`).
**Итог:** «lusher»-цели (register-neutral gadget, не просто hang) не найдено (bounded-negative с positive control); `b .` — уже минимальный класс «ноль регистров/ноль памяти». Watchdog-kick+loop не найден: WDT-строк 0, magic-паттернов (`mov #0x5a/#0xa5` → MMIO) 0; 3 статических бесконечных MMIO-цикла (clock-блок, loop_start `0x58a0/0x597c/0x5990`, записи в `0x300021b0/0x30002034`) непригодны (loop_start содержит `0x00`, т.е. не 3-байтная цель, и это clock-конфигурация, а не WDT).

## 4. Итоговая сводная таблица трёх PC-примитивов

`[Статически]` Формат запроса: `GET /?data=<json> HTTP/1.1`; ключ `command` (lowercase, length 7); значение = следующий entry после ключа; `#`/`'` в URL кодируются `%23`/`%27`.

| | **StartMovieStream** `0x155f88` | **RCMFAdjust** `0x1562a0` | **RCDShootCntSet** `0x156378` |
|---|---|---|---|
| таблица/idx | `0x6b86ac` #31 | #36 | #37 |
| поле-источник длины | `ViewSize` (type8, len key 8) / `FrameRate` | `Operation` (type9, len 9) | `Cnt` (type3, len 3) |
| sink (memcpy) | `0x1560bc` dest `sp+4` | `0x15630c` dest `sp+0` | `0x1563f0` dest `sp+1` |
| push/кадр | `push {r1..fp,lr}` = 0x28 | `push {r1,r2,r4,r5,r6,r7,sl,lr}` = 0x20 | `push {r1,r4,r5,r6,r7,sl,lr}` = 0x1c |
| **exact len для 3-байтного PC** | **35** (ViewSize) / 38 (FrameRate) | **31** | **26** |
| lr | `sp+0x24` | `sp+0x1c` | `sp+0x18` |
| value[filler] | 32×`'A'` | 28×`'A'` | 23×`'A'` |
| адресные байты (позиции) | `48 27 23` (32..34) | `48 27 23` (28..30) | `48 27 23` (23..25) |
| high byte lr | `sp+0x27` не пишется = `0x00` | `sp+0x1f` = `0x00` | `sp+0x1b` = `0x00` |
| восстановленные из filler | `r2,r3,r4,r5,r6,r7,sl,fp` | `r1,r2,r4,r5,r6,r7,sl` | `r4,r5,r6,r7,sl` (r1 частично) |
| `r0` | `0` (эпилог) | `0`/`-1` | `0`/`-1` |
| эпилог/PC | `0x376e4`: `mov r0,#0; pop {…,pc}`, pc из `sp+0x24` | `0x799ac`/`0x10158c`: `pop {…,pc}`, pc из `sp+0x1c` | `0x124548`/`0x1134bc`: `pop {…,pc}`, pc из `sp+0x18` |
| цель | **`0x232748`** (`b .`), резерв `0x323c78` | то же | то же |
| JSON-payload (после URL-decode) | `{"command":"StartMovieStream","path":"x","ViewSize":"<32×A>H'#","FrameRate":"1"}` — 106 Б | `{"command":"RCMFAdjust","Operation":"<28×A>H'#"}` — 70 Б | `{"command":"RCDShootCntSet","Cnt":"<23×A>H'#"}` — 63 Б |
| URL-encoded data | 142 Б (`%22`=кавычки, `%27`=`'`, **`%23`=`#`**) | 90 Б | 83 Б |
| запас по request-line | 128 Б запрос ≪ `0xfff−9≈4086` | 90 Б | 83 Б |

**Обязательные условия:** длина значения **ровно** 35/31/26 (иначе high byte lr ≠ `0x00` → PC вне `0x00xxxxxx` → краш); в value/filler нет `0x00/0x22/0x5c`; `#` кодировать `%23` (иначе URL-фрагмент обрежет запрос), `'` — `%27` (опционально); control/high-байты — `%XX`.

## 5. Рекомендация для возможного будущего теста

`[Статически + live]`
1. **StartMovieStream (35 Б)** — единственный **live-подтверждённый** PC-контроль на этой камере (payload `ViewSize` len=35, цель `0x232748` → HTTP завис на 5+ мин, камера/сеть живы, потребовался ручной power cycle). Caller/прозрачность/fault-safety доказаны максимально; поведение цели известно. **Рекомендуется, если приоритет — минимум неизвестных.**
2. **RCDShootCntSet (26 Б)** — самый короткий, простейший пост-путь (`strtol` на filler `'A'` сразу выходит), обе ветки к `pop {…,pc}`; полная статика, live нет. **Рекомендуется, если критична минимальная длина payload.**
3. **RCMFAdjust (31 Б)** — резерв: 4×bounded `strcmp` (`NearF/NearS/FarF/FarS`), обе ветки к pop; без преимуществ ни по длине, ни по доказанности.
**Дисциплина:** при любом живом тесте — точная длина, `%23` для `#`, готовность к power cycle; решение — отдельно с владельцем, в этом проходе ничего не отправлялось.

## 6. Критика собственного вывода

1. Поведение `b .` для RCDShootCntSet/RCMFAdjust живьём не подтверждено (только StartMovieStream); перенос — структурный.
2. Watchdog статически не подтверждён ни в какую сторону (строк/магии 0; live-наблюдение «авто-reset нет» — `[ГИПОТЕЗА]`, WDT выключен или пинается другими потоками).
3. «Lusher»-цели искались в окнах ±0x400 и по всему `.text` для `b .`/`bx lr`/`mov r0,r0;b .` — bounded-negative, не абсолютное отрицание (другие register-neutral последовательности не исключены).
4. Транспорт `%XX`/`%23` живьём не проверялся; exact-длина критична — при ошибке high byte lr ломает PC-инвариант.
5. `[Проверено на камере: нет]`; `derived/trusted/*` не изменялись; на камеру ничего не отправлялось; патчи не предлагались.
