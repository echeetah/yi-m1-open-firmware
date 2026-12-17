# REA-проход 2: 14 вызывающих `0x154c44` — независимая побайтовая верификация (task-47)

Дата: 2026-10-25, Europe/Belgrade. Второй проход `task-47` (кросс-проверка к `task-43`; его отчёты не открывались). Продолжение [прохода 1](REA_HTTP_CALLERS_CROSSCHECK_FIRST_PASS_RU.md). Read-only, офлайн. **[Проверено на камере: нет.]**

Evidence: [rea-callers-x-second-pass.json](../evidence/rea-callers-x-second-pass.json); проход 1: [rea-callers-x-first-pass.json](../evidence/rea-callers-x-first-pass.json).

## 1. Верификация вторым, независимым от дизассемблера методом

`[Статически]` **Raw-скан** всех 4-байтных слов `.text` по ARM BL-энкодингу (`cond=0xE`, `bits27-25=101`, `target = A + 8 + (sign_extend(imm24)<<2)`) даёт **ровно 14** BL с target `0x154c44` — тот же набор, что regex по objdump-листингу и что список задания:

```
0x155674 (ebfffd72)  0x1556d8 (ebfffd59)  0x155740  0x1557a8  0x155814
0x155878  0x15598c  0x1559f4  0x155a5c  0x155b48  0x155b6c
0x155bdc  0x155c48  0x156470
```

`[Статически]` Положительный контроль метода: тот же raw-скан находит и другие известные BL (например, 13 вызовов `0x1900c0` в handler'ах, 45 handler-адресов таблицы), т.е. «14» — не побочный продукт слепого сканера.

## 2. Побайтовая проверка ключей и таблицы

`[Статически]` Для каждой из 13 команд проверена цепочка: `ldr r1,[pc,#imm]` (байты) → слот `A+8+imm` (слово) → байты строки в секции. Ниже — ключи и адреса (полные байты — в evidence):

| команда | ключ | ldr | слот | слово | строка (16 байт) |
|---|---|---|---|---|---|
| RCMeteringModeSet | `MeteringMode` | `0x155640` | `0x155a9c` | `0x6b8366` | `4d 65 74 65 72 69 6e 67 4d 6f 64 65 00` |
| RCFocusModeSet | `FocusMode` | `0x1556a4` | `0x155aa4` | `0x6b8373` | `46 6f 63 75 73 4d 6f 64 65 00` |
| RCImageQualitySet | `ImageQuality` | `0x15570c` | `0x155aac` | `0x6b837d` | `…` |
| RCImageAspect | `ImageAspect` | `0x155774` | `0x155ab4` | `0x6b838a` | `…` |
| RCFileFormatSet | `FileFormat` | `0x1557dc` | `0x155abc` | `0x6b8396` | `…` |
| RCDriveModeSet | `DriveMode` | `0x155844` | `0x155ac4` | `0x6b83a1` | `…` |
| RCShutterSpeedSet | `ShutterSpeed` | `0x155958` | `0x155ad8` | `0x6b83b8` | `…` |
| RCEVSet | `EV` | `0x1559c0` | `0x155ae0` | `0x6b83c5` | `45 56 00` |
| RCISOSet | `ISO` | `0x155a28` | `0x155ae8` | `0x6b83c8` | `49 53 4f 00` |
| RCWBSet | `WB` | `0x155b04` | `0x155e94` | `0x152808` (`.text`!) | `57 42 00` |
| RCChooseColorMode | `ColorMode` | `0x155ba8` | `0x155e9c` | `0x6b83cc` | `…` |
| RCSwitchDialMode | `DialMode` | `0x155c10` | `0x155ea4` | `0x6b83d6` | `…` |
| RCVideoFormatSet | `Resolution` | `0x15643c` | `0x156520` | `0x6b8416` | `…` |

`[Статически]` Все строки прочитаны побайтово и совпали с ожидаемыми; `"WB"` действительно лежит в `.text` (`0x152808`), рядом — `"%sK"` (`0x152804`), что согласуется с fallback-веткой Kelvin в `RCWBSet` (см. §3).

`[Статически]` Таблица `0x6b86ac`: 45 записей по 8 байт; для 13 команд байты записей `{name_ptr; handler}` сверены с таблицей (evidence `verification_14[].table_record_bytes`). Единственный литерал таблицы — `0x1567d0 = 0x6b86ac` (диспетчер `0x1567d8`); после конца таблицы (`0x6b8814`) начинается строка `"RC only…"`, на которую ссылается `0x156980`. Литерала `0x6b86f0` в `.text/.rodata/.data` **нет** (положительный контроль: литерал `0x6b86ac` находится, `0x6b86f0` — нет).

`[Статически]` `0x1900c0` — bounded byte-compare: `movs r2,r2; moveq r0,#0; …ldrb/ldrb; subs; …` (лимит `r2`), что подтверждает назначение ключевых литералов, передаваемых в `r1`.

## 3. CFG и dict id

`[Статически]` Все 14 call-site ведут к `0x154c44` из handler'а, найденного по таблице; прологи подтверждены:

* 12 handler'ов: `push {r4,r5,r6,r7,sl,lr}` + `mov sl,r0; bl 0x384d90` (распаковка аргументов) + цикл `bl 0x156aec/0x156a24/0x15699c → ldr r1,=key → bl 0x1900c0 → ветка совпадения → bl 0x154c44`;
* `RCWBSet` (`0x155a70`): `push {…}; mov r5,r0; bl 0x5af7c; ldr r7,[sp,#24]` + цикл `bl 0x156988 → ldr r1,=WB → bl 0x1900c0`; **два** вызова `0x154c44`: `0x155b48` (основной) и `0x155b6c` (fallback после `r0<0` или `r0==5`, перед ним `0x1623f0(5)` и `0xf348` пересобирают значение).

`[Статически]` В теле `0x154c44` `r2` сравнивается с `[dict_entry]` (таблица `0xc09c1d00`, stride `0x148`), т.е. `r2` — селектор словаря. Собранные dict id call-site'ов: `MeteringMode=0, FocusMode=1, ImageQuality=2, ImageAspect=3, FileFormat=4, DriveMode=5, ShutterSpeed=7, EV=8, ISO=9, ColorMode=11, DialMode=12, WB=13, Resolution=14`. Для `FileFormat` id приходит из helper'а `0xdd0d4` (`mov r0,r5; mov r2,#4; bx lr`), для `DialMode` — из `0x739a4` (`… r2,#12`); остальные — immediate `mov r2,#N` перед вызовом. id `6` и `10` в этих 14 не встречаются.

## 4. Сверка с `yi-m1-remote-control`

`[Статически]` `const_http_cmd.py`: все 13 команд присутствуют; **12 — `# Done`**, `RCVideoFormatSet` — `# Confirmed` (ключ `"Resolution"`). `command_http.py`: все 13 ключей присутствуют (`MeteringMode, FocusMode, ImageQuality, ImageAspect, FileFormat, DriveMode, ShutterSpeed, EV, ISO, ColorMode, DialMode, WB, Resolution`). **Расхождений по именам/ключам нет.**

`[Статически]` Нюанс: `# Done` в py ≠ «вызывает `0x154c44`». `RCFNSet`, `RCDoFocus`, `RCDoShooting` помечены Done, но в 14 не входят (не используют dict-валидатор); `RCVideoFormatSet` — Confirmed, но входит (dict id 14). Пометки py отражают живое тестирование, а не наличие конкретного validator-вызова.

## 5. Итог: 14/14, расхождения

| параметр | значение |
|---|---|
| Call-site разрешено | **14/14** |
| Уникальных команд | **13** (RCWBSet — 2 call-site: `0x155b48`, `0x155b6c`) |
| Команд в py | 13/13 |
| py-статус | 12 `Done` + 1 `Confirmed` (`RCVideoFormatSet`) |
| Ключи в py | 13/13 |
| «`0x6b86f0`» | не база таблицы, а внутренний обработчик `GetCameraStatus` в таблице `0x6b86ac` (45 записей); ссылок-литералов нет |
| Ключ `WB` | в `.text` `0x152808`, не в `.rodata` |
| dict id | 11 immediate, 2 через helper, WB fallback наследует 13 |

**Расхождений с py-репозиторием нет.** Единственное «расхождение с ожиданием 14/14 команд» — арифметика: 14 call-site = 13 команд из-за двух вызовов в `RCWBSet`.

## 6. Критика собственного вывода

1. `[Статически]` Оба метода (objdump-regex и raw BL-скан) независимы от **чужих отчётов**, но опираются на один и тот же файл `.text`; это не защищает от ошибки в самом доверенном дампе (SHA `d4473ea2…`).
2. `[Статически]` «`0x1900c0` — bounded compare» установлено по коду (лимит `r2`), но семантика возврата (знак разницы) для match-ветки не проверялась за пределами `cmp #0`/`beq`.
3. `[ГИПОТЕЗА]` Смысл dict id (какая запись `0xc09c1d00`) не раскрыт; утверждение ограничено тем, что `r2` сравнивается в `0x154c44`.
4. `[Статически]` Достижимость переполнения в runtime не измерялась: только статический путь `loop→match→bl 0x154c44`; HTTP-запросы не отправлялись.
5. `[Проверено на камере: нет]` Всё офлайн.

## 7. Ответ на задачу

`[Статически]` Карта построена полностью: **14/14** call-site → 13 HTTP-команд, ключи и литералы разрешены, positive controls (`RCFocusModeSet`, `RCMeteringModeSet` + бонус `RCVideoFormatSet` из py-комментария) воспроизведены. С py-репозиторием расхождений по именам и ключам нет; 12 команд `Done`, 1 `Confirmed`. Расхождения-уточнения: RCWBSet дважды; `0x6b86f0` — не база таблицы; `WB` в `.text`; dict id двух команд из helper'ов.

Evidence: [rea-callers-x-second-pass.json](../evidence/rea-callers-x-second-pass.json) (`verification_14` — байты BL, записей таблицы, ldr/слота/строки; `discrepancies_vs_expectation`; `critique`).
