# REA-проход 1: точные JSON-payload'ы для трёх PC-примитивов (task-115)

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент (`uart-debug-auditor`), team task `task-115` (task-111 не открывался). Read-only, **статика**; на камеру ничего не отправлялось. **[Проверено на камере: нет; live-положительный контроль — чужой тест ViewSize.]**

Метод: `objdump`/Capstone по `derived/trusted/text.decompressed` (VMA `0x2000`) + построение и проверка строк. Positive control — [STARTMOVIESTREAM_LIVE_TEST_RU.md](../research/STARTMOVIESTREAM_LIVE_TEST_RU.md) (ViewSize len=35, сработал).

Evidence: [rea-turn20-payloads-x-first-pass.json](../evidence/rea-turn20-payloads-x-first-pass.json).

## (e) Имена: диспетчер и ключи

`[Статически]` Ключ `"command"` — inline `0x156978` (7 байт `63 6f 6d 6d 61 6e 64`); диспетчер `0x1567ec: cmpeq r2,#7` + `strcmp 0x1900c0`, значение = **следующий entry** (`0x1568b0` читает поля `[sl,#0x10]` next entry). Таблица `0x6b86ac` (45 записей): idx31 `StartMovieStream`→`0x155f88`, idx36 `RCMFAdjust`→`0x1562a0`, idx37 `RCDShootCntSet`→`0x156378`.

`[Статически]` Поле `r2`, проверяемое перед `strcmp`, — **длина ключа**: `command` 7 (`0x1567ec`), `path` 4 (`0x155fd0`), `ViewSize` 8 (`0x15602c`), `FrameRate` 9 (`0x156058`), `Operation` 9 (`0x156a2c`), `Cnt` 3 (`0x1563a0`). Getter `0x156c0c` читает `[r1+0x14]/[r1+0x18]`, где `r1 = entries_base + idx*16` ⇒ это поля **следующего (value) entry**; т.е. значение = следующий entry.

Все имена найдены: `StartMovieStream` (`0x6b87a4`), `RCMFAdjust` (`0x6b863f`), `RCDShootCntSet` (`0x6b864a`), `path` (`0x1553f8`), `ViewSize` (`0x1561d8`), `FrameRate` (`0x1561e4`), `Operation` (`0x1564e4`), `Cnt` (rodata `0x6b840f`).

## Точные payload'ы (после URL-декодирования)

`[Статически]` Адрес-пример из live-каталога — `0x00232748` (`b .`), байты `48 27 23`.

### 1. StartMovieStream / ViewSize / len=35

```json
{"command":"StartMovieStream","path":"x","ViewSize":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH'#","FrameRate":"1"}
```

* value = `32×'A' + 48 27 23` = **35 байт**; адресные позиции **[32..34]**;
* URL-encoded data (142 Б):
```
data={%22command%22:%22StartMovieStream%22,%22path%22:%22x%22,%22ViewSize%22:%22AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH%27%23%22,%22FrameRate%22:%221%22}
```

### 2. RCMFAdjust / Operation / len=31

```json
{"command":"RCMFAdjust","Operation":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAH'#"}
```

* value = `28×'A' + 48 27 23` = **31 байт**; позиции **[28..30]**;
* URL-encoded data (90 Б):
```
data={%22command%22:%22RCMFAdjust%22,%22Operation%22:%22AAAAAAAAAAAAAAAAAAAAAAAAAAAAH%27%23%22}
```

### 3. RCDShootCntSet / Cnt / len=26

```json
{"command":"RCDShootCntSet","Cnt":"AAAAAAAAAAAAAAAAAAAAAAAH'#"}
```

* value = `23×'A' + 48 27 23` = **26 байт**; позиции **[23..25]**;
* URL-encoded data (83 Б):
```
data={%22command%22:%22RCDShootCntSet%22,%22Cnt%22:%22AAAAAAAAAAAAAAAAAAAAAAAH%27%23%22}
```

## (a)–(c) Проверки

`[Статически]`

* **(a)** длины 35/31/26 достижимы: 32/28/23 `'A'` + 3 адресных байта; в декодированном value **нет** `0x00/0x22/0x5c`.
* **(b)** позиции совпадают с заданием: SMS `value[32..34]`, RCMF `value[28..30]`, RCD `value[23..25]` (последние три байта value = 3 младших байта адреса; старший остаётся `0x00` из LR).
* **(c)** filler `'A' = 0x41` — обычный JSON-символ; ровно так был набран живой ViewSize-payload (32×A) — JSON не ломается.

## (d) Доп. поля

`[Статически]` Каждая пара `key:value` даёт отдельные entries; handler ищет ключ по длине+`strcmp` и берёт следующий entry. Поэтому лишние поля (`path`, `FrameRate`, `x`, `y` и т.п.) **не меняют** длину выбранного value и его позиции; порядок остальных пар роли не играет (command держим первым, как в live-шаблоне). У SMS обязательны все три ключа (`path`, `ViewSize`, `FrameRate`) — при отсутствии обязательного handler выходит с ошибкой (live: 404).

## Адресные кандидаты

`[Статически]` Все из каталога проходят фильтр `0x00/0x22/0x5c`: `0x232748` → `48 27 23`; `0x323c78` → `78 3c 32`; `0x2334d4` → `d4 34 23` (в URL `%D4`); `0x2334f4` → `f4 34 23` (в URL `%F4`). Байты >`0x7f` передаются через `%XX` — url_decode даёт нужный байт, токенизатор байтовый.

## (e) Capacity

`[Статически]` JSON 106/70/63 Б; URL-encoded `data=` 142/90/83 Б — против default request-line `0xfff` (~4095) запас >20×.

## Границы

* `[Статически]` `#` и `'` в URL кодируются `%23`/`%27` (URI-fragment и безопасность); иначе `#` обрежет запрос.
* `[Статически]` Формат проверен структурно; RCMF/RCD payload'ы **не** live (только ViewSize).
* `[ГИПОТЕЗА]` Точная модель entries (поле = длина ключа, value = следующий entry) выведена из 6 проверок `r2==len(key)` и смещений getter'а; полной структуры entries нет.
* `[Проверено на камере: нет]` Наши payload'ы на камеру не отправлялись.

## Критика

1. `[Статически]` Схема `value = следующий entry` подтверждена кодом диспетчера/ getter'а, но не отдельным live-экспериментом для RCMF/RCD.
2. `[ГИПОТЕЗА]` Доп. поля не влияют на порядок — по коду; запрос с `x`/`y` не гонялся.
3. `[Статически]` Адрес `0x232748` уже live-подтверждён; остальные кандидаты — только статический фильтр.
