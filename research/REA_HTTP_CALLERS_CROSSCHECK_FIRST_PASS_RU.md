# REA-проход 1: независимая карта 14 вызывающих `0x154c44` (task-47)

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент (`uart-debug-auditor`), team task `task-47` — кросс-проверка к `task-43`. **Отчёты/данные `task-43` не открывались** (принцип независимости). Метод: полный `arm-none-eabi-objdump -D` листинг `.text` (VMA `0x2000`, SHA `d4473ea2…df65`), побайтовое чтение `.rodata`, сверка с `yi-m1-remote-control/prot_http/{const_http_cmd.py,command_http.py}`. Read-only, офлайн. **[Проверено на камере: нет.]**

Evidence: [rea-callers-x-first-pass.json](../evidence/rea-callers-x-first-pass.json).

## Ответ (краткий)

`[Статически]` **Разрешены все 14/14 вызывающих.** Они принадлежат **13 разным HTTP-командам** (RCWBSet имеет два call-site). Для каждой найдены: handler-function, имя команды по таблице `0x6b86ac`, строковый ключ параметра и его литерал; сверка с `const_http_cmd.py`: **все 13 команд присутствуют**, из них **12 помечены `# Done`**, одна (`RCVideoFormatSet`) — `# Confirmed` (ключ `"Resolution"`). Расхождений с py-репозиторием по именам/ключам нет; два известных positive control (`RCFocusModeSet`, `RCMeteringModeSet`) воспроизведены независимо.

## 1. Метод

`[Статически]` `arm-none-eabi-objdump -D /tmp/m1elf/text.elf` → 1 111 317 строк. Census `bl 154c44` по полному листингу даёт **ровно 14** адресов, совпадающих с заданием: `0x155674, 0x1556d8, 0x155740, 0x1557a8, 0x155814, 0x155878, 0x15598c, 0x1559f4, 0x155a5c, 0x155b48, 0x155b6c, 0x155bdc, 0x155c48, 0x156470`.

`[Статически]` Таблица HTTP-команд: `.rodata 0x6b86ac`, записи по 8 байт `{char* name; u32 handler}`, **45 записей**; последняя — `RCEisSwitchSet→0x1566b0`, далее строка `"RC only…"` (`0x6b8814`). Единственная ссылка на таблицу в коде — литерал `0x1567d0 = 0x6b86ac` (в диспетчере `0x1567d8+`: цикл `ldr r1=[entry.name]; bl 0x1900c0; совпало → dispatch`).

`[Статически]` Для каждого caller: handler = ближайшая снизу запись таблицы (интервал до следующего handler); ключ = `ldr r1,[pc,#imm]` перед `bl 0x1900c0` (bounded string compare: `movs r2,r2`, лимит `r2`, `r2=0 → равны`), слот `A+8+imm` → слово → строка. Проверялся и `r2` (dict id), передаваемый в `0x154c44`: в теле `0x154c44` (`0x154c60–0x154c68`) `r2` сравнивается с `[dict_entry]` — это селектор словаря; найдено 14 различных id (см. §3).

## 2. Таблица 14/14

| # | caller | handler | HTTP-команда (py) | py-статус | ключ | литерал ключа (слот→строка) | dict id |
|---|---|---|---|---|---|---|---|
| 1 | `0x155674` | `0x155620` | `RCMeteringModeSet` | **Done** | `MeteringMode` | `0x155a9c→0x6b8366` | 0 |
| 2 | `0x1556d8` | `0x155688` | `RCFocusModeSet` | **Done** | `FocusMode` | `0x155aa4→0x6b8373` | 1 |
| 3 | `0x155740` | `0x1556ec` | `RCImageQualitySet` | **Done** | `ImageQuality` | `0x155aac→0x6b837d` | 2 |
| 4 | `0x1557a8` | `0x155754` | `RCImageAspect` | **Done** | `ImageAspect` | `0x155ab4→0x6b838a` | 3 |
| 5 | `0x155814` | `0x1557bc` | `RCFileFormatSet` | **Done** | `FileFormat` | `0x155abc→0x6b8396` | 4 (helper `0xdd0d4`) |
| 6 | `0x155878` | `0x155828` | `RCDriveModeSet` | **Done** | `DriveMode` | `0x155ac4→0x6b83a1` | 5 |
| 7 | `0x15598c` | `0x155938` | `RCShutterSpeedSet` | **Done** | `ShutterSpeed` | `0x155ad8→0x6b83b8` | 7 |
| 8 | `0x1559f4` | `0x1559a0` | `RCEVSet` | **Done** | `EV` | `0x155ae0→0x6b83c5` | 8 |
| 9 | `0x155a5c` | `0x155a08` | `RCISOSet` | **Done** | `ISO` | `0x155ae8→0x6b83c8` | 9 |
| 10 | `0x155b48` | `0x155a70` | `RCWBSet` | **Done** | `WB` | `0x155e94→0x152808` (`.text`!) | 13 |
| 11 | `0x155b6c` | `0x155a70` | `RCWBSet` (fallback) | **Done** | `WB` | тот же литерал | 13 |
| 12 | `0x155bdc` | `0x155b8c` | `RCChooseColorMode` | **Done** | `ColorMode` | `0x155e9c→0x6b83cc` | 11 |
| 13 | `0x155c48` | `0x155bf0` | `RCSwitchDialMode` | **Done** | `DialMode` | `0x155ea4→0x6b83d6` | 12 (helper `0x739a4`) |
| 14 | `0x156470` | `0x15641c` | `RCVideoFormatSet` | **Confirmed** | `Resolution` | `0x156520→0x6b8416` | 14 |

`[Статически]` Все строки ключей проверены по байтам: `"MeteringMode"`, `"FocusMode"`, `"ImageQuality"`, `"ImageAspect"`, `"FileFormat"`, `"DriveMode"`, `"ShutterSpeed"`, `"EV"`, `"ISO"`, `"WB"`, `"ColorMode"`, `"DialMode"`, `"Resolution"`. Все 13 ключей присутствуют в `command_http.py` (см. evidence, `commands_13`).

## 3. Короткий CFG caller → handler → `0x154c44`

`[Статически]` Для 12 из 13 команд handler-функция начинается так:

```
push {r4,r5,r6,r7,sl,lr}
mov sl,r0 ; bl 0x384d90        ; распаковка аргументов (r4,r5,r6,r7)
loop: bl 0x156aec / 0x156a24 / 0x15699c   ; выбрать запись запроса
      ldr r1,=<key>            ; .rodata (или .text для WB)
      add r0,r0,r5 ; bl 0x1900c0          ; bounded compare поля с ключом
      совпало → bl 0x156a68 ; mov r2,<dict> ; bl 0x154c44
      bl 0x1569c0(...) ; b 0x1131cc
```

`[Статически]` Исключение — `RCWBSet` (`0x155a70`): `push {r4,r5,r6,r7,sl,lr}; mov r5,r0; bl 0x5af7c; ldr r7,[sp,#24]`, затем тот же цикл с `bl 0x156988`/`0x1900c0` и **два** вызова `0x154c44`:

* `0x155b48` — основной путь (`r2=13`);
* `0x155b6c` — **fallback**: если первый вызов вернул `<0` или `5`, вызываются `0x1623f0(5)` и `0xf348` (пересборка значения, в т.ч. `"%sK"`-формат для Kelvin), затем повторный `0x154c44` с тем же ключом `"WB"` и `r2=13`.

`[Статически]` Для `RCFileFormatSet` и `RCSwitchDialMode` dict id не immediate: helper `0xdd0d4` возвращает `r2=4`, helper `0x739a4` — `r2=12` (оба: `mov r0,r5; mov r2,N; bx lr`). Итоговый набор dict id: 0,1,2,3,4,5,7,8,9,11,12,13,14 — по одному на команду (6 и 10 в этих 14 не встречаются).

## 4. Positive control

`[Статически]` Воспроизведены независимо (не из task-43):

1. `RCFocusModeSet`: caller `0x1556d8` → handler `0x155688` → ключ `"FocusMode"` (слот `0x155aa4`→`0x6b8373`) — совпадает с `command_http.py:84` (`"FocusMode"`).
2. `RCMeteringModeSet`: caller `0x155674` → handler `0x155620` → ключ `"MeteringMode"` (слот `0x155a9c`→`0x6b8366`) — совпадает с `command_http.py:76` (`"MeteringMode"`).
3. Бонус-контроль из py-комментария: `RCVideoFormatSet` — handler `0x15641c` и ключ-строка `0x6b8416` (`"Resolution"`) точно совпали с комментарием в `const_http_cmd.py` («handler at 0x0015641c, key string at 0x006b8416»).

## 5. Расхождения / нюансы

1. **14 call-site ≠ 14 команд**: `RCWBSet` (`0x155a70`) вызывается из `0x155b48` (основной) и `0x155b6c` (fallback). Итого 13 команд.
2. **`0x6b86f0` — не база таблицы**: это внутренний слот handler'а `GetCameraStatus` внутри таблицы `0x6b86ac`; литерала `0x6b86f0` в `.text/.rodata/.data` нет; таблица — 45 записей от `0x6b86ac`.
3. **Ключ `WB` лежит в `.text`** (`0x152808`, рядом строка `"%sK"`), а не в `.rodata`; остальные 12 — в `.rodata`.
4. **dict id** для двух команд приходит из helper'ов (`0xdd0d4`, `0x739a4`), а не `mov r2,#N`.
5. **`# Done` в py ≠ вызов `0x154c44`**: `RCFNSet`, `RCDoFocus`, `RCDoShooting` помечены Done, но не входят в 14 (не используют dict-валидатор); наоборот, `RCVideoFormatSet` — `Confirmed`, не `Done`. Расхождения с py по именам/ключам **нет**.

## 6. Критика собственного вывода

1. `[Статически]` Независимость от `task-43`: его отчёты не открывались; сверка только с py-репозиторием и собственным дизассемблером. Однако оба моих метода используют один и тот же файл `.text` — это независимость от чужого анализа, не от бинаря.
2. `[Статически]` «handler из таблицы = начало функции» подтверждено прологом `push {r4,r5,r6,r7,sl,lr}` + `bl 0x384d90` (для WB — `bl 0x5af7c`); для всех 13 handler'ов это выполняется.
3. `[Статически]` «caller ведёт к переполнению» — только статический путь `loop→strcmp→bl 0x154c44`; runtime-достижимость (валидный HTTP-запрос, поля/индексы) не измерялась.
4. `[ГИПОТЕЗА]` Семантика dict id (какая запись таблицы `0xc09c1d00` соответствует id) не раскрыта; id подтверждён только как `r2`, сравниваемый в `0x154c44`.
5. `[Проверено на камере: нет]` Живых HTTP-запросов не отправлялось.

## 7. Evidence

* [evidence/rea-callers-x-first-pass.json](../evidence/rea-callers-x-first-pass.json) — таблица 45 handler'ов, 14 caller-строк (handler/key/литерал/dict id/CFG), py-сверка (13 команд), positive control, расхождения.
* Команды:
  ```sh
  arm-none-eabi-objdump -D /tmp/m1elf/text.elf > /tmp/text.objdump.txt   # 1 111 317 строк
  grep -c "bl\s*154c44" /tmp/text.objdump.txt                            # 14
  arm-none-eabi-objdump -D --start-address=0x154c44 --stop-address=0x154d30 /tmp/m1elf/text.elf
  ```
