# REA-проход Lead (turn 10): HTTP 0x154c44 — транспортный сканер, Tier D, безопасные цели, карта 14 вызовов

Дата: 2026-10-25, Europe/Belgrade. Роль: Lead второго независимого агента (turn 10).
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed` (SHA-256: `.text d4473ea2…df65`, `.rodata 128e19ea…7fea`, `.data 0938ef22…71a4`); образ не патчился, камера/прибор не использовались, HTTP/BLE не отправлялись.
Все новые выводы `[Статически]`; `[Проверено на камере: нет]`. Прибор-монитор не подключён, весь трек офлайн.

Отчёты: [REA_HTTP_SCANNER_FIRST_PASS_RU.md](REA_HTTP_SCANNER_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_SCANNER_SECOND_PASS_RU.md); кросс-проверка [REA_HTTP_SCANNER_CROSSCHECK_FIRST_PASS_RU.md](REA_HTTP_SCANNER_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_SCANNER_CROSSCHECK_SECOND_PASS_RU.md); [REA_HTTP_SAFE_TARGETS_FIRST_PASS_RU.md](REA_HTTP_SAFE_TARGETS_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_SAFE_TARGETS_SECOND_PASS_RU.md); [REA_HTTP_CALLERS_MAP_FIRST_PASS_RU.md](REA_HTTP_CALLERS_MAP_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_CALLERS_MAP_SECOND_PASS_RU.md); кросс-проверка [REA_HTTP_CALLERS_CROSSCHECK_FIRST_PASS_RU.md](REA_HTTP_CALLERS_CROSSCHECK_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_CALLERS_CROSSCHECK_SECOND_PASS_RU.md); [REA_DIAG_DATAPHASE_FIRST_PASS_RU.md](REA_DIAG_DATAPHASE_FIRST_PASS_RU.md) + [SECOND_PASS](REA_DIAG_DATAPHASE_SECOND_PASS_RU.md); [REA_HTTP_TRAVERSAL2_FIRST_PASS_RU.md](REA_HTTP_TRAVERSAL2_FIRST_PASS_RU.md) + [SECOND_PASS](REA_HTTP_TRAVERSAL2_SECOND_PASS_RU.md).

---

## 0. Ответ на главный вопрос: Tier D — НЕТ; Tier B/C — ДА

`[Статически]` **Tier D (произвольные байты, включая `\x00`) недостижим** — четыре независимых NUL-барьера:
1. HTTP-слой: URI — C-строка (`strlen 0x42c238` → `0x412cb0` → `alloc+1 0x4156a4` → `strcpy 0x42c1f0`/`0x412cd4`); `%00` декодируется в `0x00` (`0x414fb0`), после чего строка обрезается (компакция останавливается `0x415024–0x415028`).
2. RC-диспетчер: `0x14f5b8 strlen` JSON-базы (`0x190130`).
3. JSON-токенизатор `0x1600cc`: `0x1601dc ldrsb` → `0x1601e0 cmp #0` → `0x1601e8 mvn r0,#2` (ошибка «незавершённая строка»), запись entries не создаётся.
4. Length-based альтернативы для этого обработчика нет: читается URI+7 и длина = strlen.

`[Статически]` **Tier B/C (NUL-free, произвольные не-NUL байты) — ДА, байтово.**
Токенизатор `0x1600cc` специально обрабатывает только `0x22` (кавычка = конец строки), `0x5c` (escape; валидируется и пропускается, в буфер не декодируется — `0x160468` только счётчик) и `0x00` (терминатор/ошибка). **Все остальные байты — `0x01–0x1f`, `0x7f`, `0x80–0xff` — обычное содержимое quoted-string**, входят в `[start,end)` как сырые смещения; потребитель (`0x156a84` → memcpy `0x163544`) ничего не преобразует.
Механизм доставки непечатных байтов: `%XX` **декодируется уже на RC-стороне** (url_decode `0x14f3f8`, единственный caller во всём `.text`; `%XX`→байт без проверки hex, `+`→0x20) — на проводе идут ASCII-символы `%`, `0-9A-F`, поэтому транспортный HTTP-фильтр не мешает; в JSON-буфере получаются сырые байты, которые сканер пропускает в span.
Ограничения Tier B/C: `0x20/0x0a/0x0d` нельзя сырыми (режут request-line — только через `%20/%0A/%0D`); `0x22` и `0x5c` в value придётся JSON-escape'ить (трансформация — избегать в адресах); `0x00` — нельзя.

**Следствие для плана:** произвольная 4-байтная запись **произвольного** значения (Tier D) невозможна; но **запись произвольного NUL-free 4-байтного значения** по произвольному адресу (Tier B/C) — возможна. Полная ROP-цепочка ограничена NUL-free словами (адреса `.text` `<0x01000000` и RAM `0xc0..0xc1..` — NUL-free; длины/счётчики с нулями — нет).

## 1. Кто заполняет entries[] (главный вопрос)

`[Статически]` **`0x384dd4` — НЕ сканер** (подтверждено двумя независимыми агентами): это сетевой модуль (`0x580`-кадр, 81-итерационный init-цикл `0x384f40 cmp r7,#0x51` — per-command массивы состояния; вызывающие `0x37be4c/0x383ca4/0x383ce0/0x38821c/0x38e878`), к JSON отношения не имеет. Таблица «имя команды → handler» в `.rodata 0x6b86ac` — 45 записей, не 81.
**Entries заполняет JSON-парсер `0x1601f4`**; для quoted-string — сканер `0x1600cc`, запись `0x16011c–0x16012c`: `stmcc r1,{type=3, start=r6+1, end=r4, 0}` по адресу `entries_base + idx*16` (`fp` — 4-й аргумент); индекс `[ctx+4]`, проверка ёмкости `0x160100–0x160108` (переполнение → `-1`); bare-token — `0x160010` (type=4). База — `c1514bc0` (роутер `0x15674c`: литерал `0x1567dc`=`c1514bb0`, +16; memset `0x190` через word-memset `0x18df70`). **Расхождение по ёмкости:** один агент читает `0x190` как слова (1600 Б = 100 записей), другой — как байты (25 записей); не закрыто (на сам NUL-барьер не влияет).
**Цепочка:** сетевой MOVRMT_COMMAND (id 0x34, таблица `0x528180`) → обработчик `0x225f8` → сообщение `0x001000F2` (`0x22718`) с payload {…,ptr} через `0x2547c` → RC-диспетчер `0x14f47c` (ветка `0x1000F2`): `ptr = [[msg+4]+8]+7` → `url_decode 0x14f3f8` → `strlen` → `0x15674c` (`r7`=JSON, `r6`=len; memset entries) → `0x1601f4`/`0x1600cc` → заполнение.
`[ГРАНИЦА]` HTTP-слой `0x41xxxx` идентифицирован по inline-строкам состояний (`PARSE_REQUEST_LINE_METHOD` `0x412a70`, `_URI` `0x412c70`, `_VERSION` `0x412d6c`, `CHECK_FOR_SESSION` `0x41319c`, `PARSE_BODY` `0x41334c`, `USER_CALLBACK` `0x413734`), но построчно чтение первой строки/лимиты буфера не разобраны; double-decode исключён по единственному caller'у `0x14f3f8`, но HTTP-код полностью не прочитан.

## 2. Каталог «безопасных для живого теста» целей (ранжирование min → риск)

| # | адрес (PC байты) | гаджет | эффект | наблюдаемость | риск/обратимость |
|---|---|---|---|---|---|
| 1 | `0x226350` (`50 63 22`) | `mov r0,#0; pop {r4,r5,r6,r7,sl,pc}` | чистый выход обработчика с `r0=0`, **ни одной записи**; кадр caller'а (len=43<48) цел | `[ГИПОТЕЗА]` ответ меняется с dict-miss-ошибки на «успех», иначе камера просто работает | минимальный/полная |
| 2 | `0x1131cc` (`cc 31 11`) | `mvn r0,#0; pop {…,pc}` | штатный эпилог, без записей | smoke-test отсутствия краха | минимальный/полная |
| 3 | `0x232748` (`48 27 23`), резерв `0x323c78` | `b .` | зависание HTTP-потока | таймаут → вероятен watchdog-reboot, затем восстановление | средний-низкий (RAM-сессия/ребут; flash/MMIO не пишутся), обратимо питанием |
| 4 | `0x3d5b68` (`68 5b 3d`) | `str r0,[r5]; pop6` | `0xFFFFFFFF` в RAM по адресу из payload | нужна наблюдаемая ячейка (GetCameraStatus handler `0x1554dc` — отображение не найдено) | средний; **Tier C теперь ДА** (0xC1 — через %-код), но не первый тест |
| 5 | `0xe2674` (`74 26 0e`) | `str r7,[r5,#0x38]; pop6` | произвольные NUL-free 4 байта по адресу из payload | как #4 | средний-высокий; Tier C, после #4 |

Проверено: адреса в `.text` (`0x2000..0x43f478`), LE, 3 младших байта без NUL; у top-3 нет store/MMIO; positive control — 59 `mov r0,#imm; pop6`, 55 `b .`, эпилог `0x1131cc` сверен по байтам.
**План будущего живого теста (только с явным разрешением владельца; не выполнялся):** baseline A (`RCFocusModeSet=AF-S`) → baseline B (невалидное value) → #1 (len=43, PC `50 63 22`), сравнить ответ; при отсутствии изменений — #3 для доказательства PC-контроля, затем power cycle.

## 3. Карта 14 вызывающих 0x154c44 (14/14, две независимые сходимости)

| caller | ключ | команда | dict | py |
|---|---|---|---|---|
| `0x155674` | MeteringMode | RCMeteringModeSet | 0 | Done |
| `0x1556d8` | FocusMode | RCFocusModeSet | 1 | Done |
| `0x155740` | ImageQuality | RCImageQualitySet | 2 | Done |
| `0x1557a8` | ImageAspect | RCImageAspect | 3 | Done |
| `0x155814` | FileFormat | RCFileFormatSet | 4 (helper `0xdd0d4`) | Done |
| `0x155878` | DriveMode | RCDriveModeSet | 5 | Done |
| `0x15598c` | ShutterSpeed | RCShutterSpeedSet | 7 | Done |
| `0x1559f4` | EV | RCEVSet | 8 | Done |
| `0x155a5c` | ISO | RCISOSet | 9 | Done |
| `0x155b48`, `0x155b6c` | WB (`.text 0x152808`) | RCWBSet | 13 / 10 (fallback, helper `0xf348`) | Done |
| `0x155bdc` | ColorMode | RCChooseColorMode | 11 | Done |
| `0x155c48` | DialMode | RCSwitchDialMode | 12 (helper `0x739a4`) | Done |
| `0x156470` | Resolution (`0x6b8416`) | RCVideoFormatSet | 14 | Confirmed (2026-07-24) |

Итого **13 уникальных команд** (RCWBSet дважды), все — заведомо живые (12 `# Done` + 1 `# Confirmed`), сверены с `yi-m1-remote-control/prot_http/const_http_cmd.py` и `command_http.py` — расхождений нет. Положительный контроль пройден дважды (MeteringMode/FocusMode воспроизведены независимо). Уточнения: `0x6b86f0` — не база таблицы (это handler-слот GetCameraStatus в таблице `0x6b86ac`, 45 записей); ключ `WB` — в `.text 0x152808`; dict id 4/12 возвращаются helper'ами.

## 4. Низкий приоритет: DIAG data-фаза и path traversal

`[Статически]` **DIAG/FORMAT data-фаза — частично.** CBW-парсер `0x30be54`: «USBC», `dCBWDataTransferLength` → `*(0xc1462b4c)`, flags → `*(0xc14cb34b)`, `CBWCB[0]` (`0xF8`), `CBWCB[3]`=субкоманда → `*(0xc14cb34a)`, `CBWCB[6..9]` → `*(0xc1462b50)`, байт `+27 == 1`. CSW «USBS». Буфер data-фазы — не статический: `table0[0]`, `table0 = *(0x3eaa70) = 0xc14b8b60` (BSS, runtime). Формат кадра: `0x1b` ESC → opcode `0x43..0x45` (`0x31054c`/`0x1160a0`) → 32-бит LE поле `b2|b3<<8|b4<<16|b5<<24` → внутренний тип 0..6 (jump-table `0x310240`) + payload; CS/CRC нет. Case `0x310318`: `cmd=0x1b00|opcode`, `len` из `0x14a450`, shim `0x310ec0` → `0x10bab4(cmd,0,len,...)`. **Не доказано:** как поля кадра превращаются в VM-регистры `r1`(ptr)/`r2`(len) для `0x108d38`, субкоманда `0x50`/`0x51`, смысл 32-бит поля/типа, инициализатор `0xc14b8b60/70`. Гейты: mode==4, «USBC», `CDB0==0xF8`, `CBW+27==1`, event-type worker `0x2fe594`. Класс бага — потенциальные 1-байтный stack OOB (`0x108d38`, несогласованная обрезка) и over-read (`0x31015c`), не доказаны.
`[Статически]` **Path traversal — условный.** Приложение **не блокирует `..`**: `path_prepare 0x22dac` (32-Б буфер; ведущий `/`/`\` → `M:`/`L:`; относительный путь копируется дословно; `/`→`\`; сравнений с `0x2e` нет). GetFile `0x24268` строит `{path,size,type=3,code=200,completion_cb=0x241e8}` → submit `0x34f41c` → `0x3533f0`: `cmp type,#3`, выбор задачи по `[c159d1c8]`, копия `0x28` request в `[obj+0x18]`, **30 байт пути** `[req+4] → [obj+0x114]`, `[obj+0x2c]=500`, `[obj+0x108]=1` — на границе проверки `..` тоже нет. **Bounded-negative:** callbacks не вызывают кандидаты FS-wrapper'ов `0x34f428/0x353928/0x3535a8/0x3536c0`; open/read/delete/rename в разобранном пути не найден; резолвер — в задаче-владельце (индекс из `[c159d1c8]`) или remote `MOVRMT` (`0x528190`, ids 0x32–0x35 → `0x22350/0x223dc/0x225f8/0x22404`). Не проверены: обработчик задачи-владельца, MOVRMT-обработчики до FS, ND1/coprocessor.

## 5. Итоговые Tier-вердикты (для планирования PoC)

| Tier | Что нужно | Достижимо | Барьер |
|---|---|---|---|
| A | len 41–43, 3-байтный PC без NUL | **ДА** (сквозной путь от рабочего клиента) | — |
| B | NUL-free, 0x80–0xff в value | **ДА** (через `%XX`-декод на RC-стороне) | request-line: raw 0x20/0x0a/0x0d нельзя |
| C | NUL-free запись 4 байт / адреса RAM | **ДА** (Tier B + write-гаджеты #4/#5) | 0x22/0x5c требуют JSON-escape; 0x00 нельзя |
| D | произвольные байты, включая `\x00` | **НЕТ** | URI C-строка, strlen JSON, токенизатор 0x00, %00-обрезка |

## 6. Живой план (не выполнялся; прибор не подключён)

1. Read-only: подтвердить по клиенту/логам, что JSON уходит сырым в URI (уже используется), и статически локализовать `[r4+8]`/7-байтный префикс payload — не влияет на NUL-барьер.
2. Статически закрыть: ёмкость entries (25 vs 100), HTTP request-line чтение/лимиты `0x41xxxx`, таблица escapes, 7-байтный префикс.
3. Любой живой тест (Tier A #1/#3) — только с отдельным явным разрешением владельца; сегодня ничего не отправлялось.

## 7. Критика собственного вывода

1. Tier D-«нет» держится на четырёх барьерах; три подтверждены двумя независимыми агентами, четвёртый (`%00`-обрезка) — одним. HTTP-слой `0x41xxxx` построчно не разобран — возможна скрытая нормализация/декод (double-decode исключён только по единственному caller'у `0x14f3f8`).
2. Tier B/C-«да» — статически по токенизатору и url_decode; **сырые 0x80–0xff на проводе** (если клиент шлёт не `%XX`, а сырые байты) не проверялись live; статически валидаций printable/ASCII в окне `0x412000–0x415000` не нашли, но HTTP-слой не разобран.
3. Расхождение ёмкости entries (25 vs 100 записей) и `0x190`-семантика memset (word-memset `0x18df70`) — не закрыто.
4. Safe-targets: #1/#3 — кандидаты, эффект наблюдаемости `[ГИПОТЕЗА]`; #4/#5 требуют наблюдаемой ячейки и Tier C-транспорта (теперь статически поддержан, но live не проверен).
5. DIAG data-фаза и traversal — частичные результаты с явными bounded-negative; ничего не отправлялось, `derived/trusted/*` не изменялись, `[Проверено на камере: нет]` для всех новых выводов.
