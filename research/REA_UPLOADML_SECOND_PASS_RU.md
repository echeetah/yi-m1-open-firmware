# REA UploadML, проход 2: независимая перепроверка (objdump)

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-71`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1** — 8 окон, независимый BL/литерал-анализ; Capstone только для разрешения ключевых одиночных инструкций.
Камера/прибор не использовались, на камеру ничего не отправлялось.
Evidence: [`evidence/rea-uploadml-second-pass.json`](../evidence/rea-uploadml-second-pass.json), генератор [`evidence/rea-uploadml-second-pass.py`](../evidence/rea-uploadml-second-pass.py) — **15 проверок, 0 расхождений, 8 окон**.
Проход 1: [REA_UPLOADML_FIRST_PASS_RU.md](REA_UPLOADML_FIRST_PASS_RU.md), [`evidence/rea-uploadml-first-pass.json`](../evidence/rea-uploadml-first-pass.json).

---

## 1. Итог перепроверки (15/15, 0 расхождений)

| Проверка | Итог |
|---|---|
| Таблица `0x6b86ac`: 45 записей; `UploadML` name `0x6b859a` → handler `0x155544`; `DeleteMLFile`→`0x155380`, `GetMLFileList`→`0x15550c`; **`GetMLFileInfo` отсутствует** | OK |
| Handler `0x155544`: `memset(ctx+0xef0,15)`, ключ `"name"` (`0x6b8361`), `memcpy` в `ctx+0xef0` без сравнения длины, ответ code `0xa`, `[ctx+0xeec]=0` | OK |
| Литералы handler'а: `ctx=0xc1515200`, ключ `name` | OK |
| В handler'е **нет `cmp` против 15** (только `mov r1,#0xf` для memset) — переполнение не ограничено | OK |
| Producer-паттерн: `UpdateFW 0x1554bc` → `[ctx+0x18]=r1`, code 5, `[ctx+0xeec]=1` | OK |
| Multipart-таблица `.data 0xc09b0800` = `form-data;` / `name=` / `filename=` / `Content-Type:` / `Content-Transfer-Encoding:` | OK |
| Литерал `0x22a20` ссылается на multipart-таблицу | OK |
| ML callback `0x23fc8` → `0x2286c(entry+4, 0x50000000, 0x1000000)` | OK |
| ML callback → `0x290d8(name, 0x50000000, len)` = запись | OK |
| Стриминговый парсер `0x2286c` работает с окном `0x50000000` | OK |
| Сравнения длин в парсере (`0x2291c/0x22950`) и база окна (`0x2295c`) | OK |
| Writer `0x290d8`: strlen, разделение по `'\\'` (`cmp #0x5c`), media-IPC `0x317444` | OK |
| Path builder: `sprintf("/XIAOYI/MASTER/%s", name)` → `0xc1514a60` → очередь `0x24c6c` → callback `0x23fc8` | OK |
| Согласованность с проходом 1 | OK |

## 2. Финальные факты (a)–(e)

### (a) Handler и «producer+queue»
`[Статически]` `UploadML` = запись #10 таблицы `0x6b86ac` (name `0x6b859a`, handler **`0x155544`**). Обработчик по паттерну **producer**, как `UpdateFW` (`0x1554bc` → `[ctx+0x18]`, flag `[ctx+0xeec]=1`) и `UpdateLenFW` (`[ctx+0x1c]`, flag 2): он лишь кладёт `name` в `ctx+0xef0` (15-байтовый буфер `0xc15160f0`), отвечает `{code:0xa}` и сбрасывает `[ctx+0xeec]=0`. **Байты файла этот handler не принимает.**

### (b) Где принимаются байты
`[Статически]` В образе есть multipart/form-data-машинерия: таблица строк `.data 0xc09b0800` (`form-data;`, `name=`, `filename=`, `Content-Type:`, `Content-Transfer-Encoding:`), используемая в `0x22764`/`0x22810`. Тело читается **стриминговым парсером `0x2286c`** из окна **`0x50000000`** с максимумом **`0x1000000` (16 МиБ)**; вызов — из ML-callback'а **`0x23fc8`** (`0x24028: bl 0x2286c`). Затем `0x24090: bl 0x290d8` — запись (`name`, окно, длина).
`[ГИПОТЕЗА]` Клиент шлёт файл отдельным POST/multipart-запросом; приложение складывает тело в окно `0x50000000` и запускает разбор/запись. Точная функция заполнения окна не найдена (граница).

### (c) Путь записи и traversal
`[Статически]` `name` → `sprintf("/XIAOYI/MASTER/%s", name)` в **`0xc1514a60`** (`0x152e80`, вызов из case `0x14f66c`), очередь `0x24c6c` (callback `0x23fc8`), writer `0x290d8` разделяет путь по `'\'` и уходит в media-IPC (`0x317444`). Фильтра `..`/`/`/`\` нет. Фактический FS-резолвер — вне `firmware.bin` (см. `REA_HTTP_TRAVERSAL3_CROSSCHECK_*`), поэтому traversal — **условный** (bounded negative), но на уровне приложения путь с `..` строится свободно.

### (d) Проверки длины
| Объект | Ёмкость | Проверка |
|---|---|---|
| `name` в `ctx+0xef0` | **15 Б** | **НЕТ** — `memcpy` (0x1555d0) с длиной из JSON; `cmp #0xf` в handler'е отсутствует |
| `sprintf` в `0xc1514a60` | не измерена | **НЕТ** — без размера |
| окно загрузки | 16 МиБ (`0x1000000`) | лимит-константа, внутренние сравнения парсера |

`[Статически]` Вырожденные входы: `name` пусто → путь-каталог `/XIAOYI/MASTER/`; 1–14 Б → без переполнения; **>15 Б → переполнение `ctx+0xef0`**; `..` → traversal-кандидат; усечённый multipart → ошибка парсера; нет поля `name` → handler возвращает `-1`.

### (e) Класс багов и достижимость
1. **[Статически, достижимо] Глобальное переполнение** `ctx+0xef0` (0xc15160f0) через `name` > 15 Б — HTTP GET JSON `{"command":"UploadML","name":"…"}`, длина запроса не ограничена константой (см. `REA_HTTP_BOUNDS_*`).
2. **[Статически] Неограниченный `sprintf`** имени в `0xc1514a60`.
3. **[Статически / ГИПОТЕЗА] Path traversal** через `name` в `/XIAOYI/MASTER/<name>`; резолв — во внешнем компоненте.
4. **[Не доказано] Арифметика стримингового парсера** на 16 МиБ-окне.
5. `GetMLFileInfo` в прошивке отсутствует (клиентская команда → 404).

## 3. Критика собственного вывода

1. `[Статически]` Парсер `0x2286c` разобран частично: его внутренняя логика длин/курсоров и потенциальные переполнения не доказаны.
2. `[ГИПОТЕЗА]` Привязка «POST body → окно 0x50000000» выведена из констант/строк media-канала; функция-заполнитель окна не найдена.
3. `[Статически]` Влияние переполнения за `ctx+0xef0` зависит от раскладки контекста `0xc1515200` за `+0xef0` (не картирована).
4. `[Статически]` Ёмкость глобального буфера `0xc1514a60` не измерена.
5. `[Статически]` FS-резолвер вне образа — traversal не закрыт.
6. `[Проверено на камере: нет]` Ничего не отправлялось.

## 4. Воспроизведение

```sh
python3 evidence/rea-uploadml-first-pass.py     # exit 0 -> evidence/rea-uploadml-first-pass.json
python3 evidence/rea-uploadml-second-pass.py    # 15/15, 0 mismatches -> evidence/rea-uploadml-second-pass.json
arm-none-eabi-objdump -D --start-address=0x155544 --stop-address=0x1555f0 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x2286c  --stop-address=0x22960 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x23fc8  --stop-address=0x24090 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x290d8  --stop-address=0x29170 /tmp/m1elf/text.elf
```
