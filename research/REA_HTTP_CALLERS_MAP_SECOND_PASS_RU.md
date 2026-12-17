# REA HTTP callers, проход 2: независимая перепроверка карты 14 вызывающих `0x154c44`

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-43`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1, `const_http_cmd.py`.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1 как второй декодер** — 17 окон по VMA, отдельный objdump-пересчёт всех `bl 0x154c44`, повторное чтение таблицы команд/словаря сырыми словами; Capstone — только для разрешения литерала ключа (сверка с проходом 1).
Камера/прибор не использовались, HTTP не отправлялся.
Evidence: [`evidence/rea-callers-second-pass.json`](../evidence/rea-callers-second-pass.json), генератор [`evidence/rea-callers-second-pass.py`](../evidence/rea-callers-second-pass.py) — **23 проверки, 0 расхождений, 17 окон**.
Проход 1: [REA_HTTP_CALLERS_MAP_FIRST_PASS_RU.md](REA_HTTP_CALLERS_MAP_FIRST_PASS_RU.md), [`evidence/rea-callers-first-pass.json`](../evidence/rea-callers-first-pass.json).

---

## 1. Итог перепроверки (23/23, 0 расхождений)

| Проверка | Итог |
|---|---|
| 14 окон: в каждом caller'е стоит ровно `bl 0x154c44` | OK (14/14) |
| Независимый objdump-census `bl 0x154c44` в `0x154c00–0x157000` = **14 сайтов**, совпали с заданием | OK |
| Цепочка ключа: `ldr rX,[pc,#…]` → литерал → `key_ptr` → строка = строка из прохода 1 (14/14) | OK |
| Таблица `0x6b86ac`: 45 записей `{name, handler}`, для всех 14 caller'ов команда→handler совпадает | OK |
| Словарь `0xc09c1d00`: `[rec]==dict_index`, `count>0` для всех 14 dict-индексов | OK |
| Гаджеты: `0xdd0d4` → `r2=4` (FileFormatSet), `0xf348` → `r2=10` (WB/Kelvin), `0x739a4` → `r2=12` (DialMode) | OK |
| `# Done` в `const_http_cmd.py` совпадает с картой для всех 14 | OK |
| Сводка прохода 1: 14 total, 13 различных команд, RCWBSet ×2 | OK |

## 2. Финальная таблица

| # | caller | handler | команда | ключ (адрес) | строка | dict | Done? |
|---|---|---|---|---|---|---|---|
| 1 | `0x155674` | `0x155620` | RCMeteringModeSet | `0x6b8366` | `MeteringMode` | 0 | **Done** |
| 2 | `0x1556d8` | `0x155688` | RCFocusModeSet | `0x6b8373` | `FocusMode` | 1 | **Done** |
| 3 | `0x155740` | `0x1556ec` | RCImageQualitySet | `0x6b837d` | `ImageQuality` | 2 | **Done** |
| 4 | `0x1557a8` | `0x155754` | RCImageAspect | `0x6b838a` | `ImageAspect` | 3 | **Done** |
| 5 | `0x155814` | `0x1557bc` | RCFileFormatSet | `0x6b8396` | `FileFormat` | 4 (гаджет `0xdd0d4`) | **Done** |
| 6 | `0x155878` | `0x155828` | RCDriveModeSet | `0x6b83a1` | `DriveMode` | 5 | **Done** |
| 7 | `0x15598c` | `0x155938` | RCShutterSpeedSet | `0x6b83b8` | `ShutterSpeed` | 7 | **Done** |
| 8 | `0x1559f4` | `0x1559a0` | RCEVSet | `0x6b83c5` | `EV` | 8 | **Done** |
| 9 | `0x155a5c` | `0x155a08` | RCISOSet | `0x6b83c8` | `ISO` | 9 | **Done** |
| 10 | `0x155b48` | `0x155a70` | RCWBSet | `0x152808` | `WB` | **13** | **Done** |
| 11 | `0x155b6c` | `0x155a70` | RCWBSet | `0x152808` | `WB` | **10** (гаджет `0xf348`) | **Done** |
| 12 | `0x155bdc` | `0x155b8c` | RCChooseColorMode | `0x6b83cc` | `ColorMode` | 11 | **Done** |
| 13 | `0x155c48` | `0x155bf0` | RCSwitchDialMode | `0x6b83d6` | `DialMode` | 12 (гаджет `0x739a4`) | **Done** |
| 14 | `0x156470` | `0x15641c` | RCVideoFormatSet | `0x6b8416` | `Resolution` | 14 | не помечен; подтверждён в комментарии |

**Итог: 14 из 14 подтверждены** (положительный контроль на 2 известных пройден дважды — в проходах 1 и 2). 13 различных команд, `RCWBSet` встречается дважды; 13/14 помечены `# Done`, `RCVideoFormatSet` документирован как подтверждённый на железе.

## 3. Уточнения по существу

1. `[Статически]` **RCWBSet — двойной вызов `0x154c44`:** сначала dict 13 (пресеты WB), затем fallback dict 10 (Kelvin) через гаджет `0xf348` (`mov r2,#0xa; mov pc,lr`). Это единственная команда с двумя переполняемыми вызовами.
2. `[Статически]` **Три dict-индекса задаются компиляторными гаджетами** (`0xdd0d4` → 4, `0xf348` → 10, `0x739a4` → 12), а не прямым `mov r2,#imm`; наивный скан «предыдущая инструкция `mov r2`» их пропускает — поэтому в проходе 1 потребовалась отдельная эвристика.
3. `[Статически]` **Словарь 6 (fnumber) не используется через `0x154c44`** — 15 записей словаря при 14 callers; `RCFNSet` проверяет числовое значение другим путём.
4. `[Статически]` Ключи — имена параметров: `MeteringMode`, `FocusMode`, `ImageQuality`, `ImageAspect`, `FileFormat`, `DriveMode`, `ShutterSpeed`, `EV`, `ISO`, `WB`, `ColorMode`, `DialMode`, `Resolution`.

## 4. Практический вывод для PoC

`[Статически]` Все 14 callers'ов копируют `value` в 20-байтовый стековый буфер до сравнения со словарём — это 14 точек переполнения, и каждая соответствует живой команде.
`[Статически]` Наиболее безопасные для будущего живого теста — 13 команд с `# Done` (+ `RCVideoFormatSet`): они заведомо маршрутизируются и штатно не ломают камеру.
`[Проверено на камере: нет]` Живых запросов не было; PoC не отправлялся.

## 5. Критика собственного вывода

1. `[Статически]` Диапазон `[handler, handler+0x400)` для принадлежности caller'а — эвристика; все 14 попали в диапазоны, но обработчики длиннее `0x400` могли бы дать другой ответ (для двух известных совпадение точное).
2. `[Статически]` `key_ldr` берётся как последний `ldr` перед `bl 0x1900c0` в обработчике; для RCWBSet ключ `WB` один и тот же в обеих ветках, что согласуется с одинаковым литералом `0x152808`.
3. `[Статически]` Три гаджета-троттла идентифицированы по первым инструкциям (`mov rX,…; mov r2,#imm; mov pc,lr`); их связь с конкретным вызовом подтверждена позицией `bl` и содержимым словаря, но остаётся выводом из декодирования.
4. `[Статически]` `# Done` — данные основного агента, не наши живые тесты.
5. `[Проверено на камере: нет]` Ничего не отправлялось.

## 6. Воспроизведение

```sh
python3 evidence/rea-callers-first-pass.py      # exit 0 -> evidence/rea-callers-first-pass.json
python3 evidence/rea-callers-second-pass.py     # 23/23, 0 mismatches -> evidence/rea-callers-second-pass.json
arm-none-eabi-objdump -D --start-address=0x155620 --stop-address=0x1564a0 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x6b86ac --stop-address=0x6b87d4 /tmp/m1elf/rodata.elf  # команды (если нужен файл-обёртка)
```
