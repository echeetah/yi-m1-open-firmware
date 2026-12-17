# REA SD PARSER, проход 1: что камера читает и парсит с SD-карты (инвентарь и первые подозрения)

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-17`, направление 4 — SD-карта).
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed`; SHA-256 сверены программно с `derived/trusted/MANIFEST.json` (`.text d4473ea2…df65`, `.rodata 128e19ea…e7fea`, `.data 0938ef22…1a4`).
Метод: строковый инвентарь по трём секциям + точные проверки слов/байтов `struct.unpack` + census прямых A32 `BL/B` + поиск потребителей литералов (`ldr pc-relative`). Второй декодер — GNU `arm-none-eabi-objdump` 2.46.1 по `/tmp/m1elf/*.elf`.
Evidence: [`evidence/rea-sd-first-pass.json`](../evidence/rea-sd-first-pass.json), генератор [`evidence/rea-sd-first-pass.py`](../evidence/rea-sd-first-pass.py) — **21 проверка, 0 расхождений, exit 0**.
Камера недоступна, прибор-монитор не подключён: всё новое — `[Статически]`; runtime — `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

---

## 0. Главный итог прохода 1

`[Статически]` Помимо `\FIRMWARE.BIN`/`\LENS_FW.lin` камера имеет **как минимум три независимых семейства парсеров файлов**:

1. **Master/JPEG-файлы** `\XIAOYI\MASTER\...` — файловая задача `0x152e80` строит путь `sprintf("/XIAOYI/MASTER/%s")` в буфер `c1514a60` и регистрирует её через `0x24c6c` с callback `0x151734`; вызывается из сетевого/HTTP event-диспетчера (`0x14f670`). Плюс write-side именование `0x1608a0/0x1608a8/0x1608c0` (`.JPG`, `/XIAOYI/MASTER/0000000`, `%s%d%s`).
2. **DCF/EXIF/DPOF metadata** — модуль `0x1014xx–0x1059xx`: строки `IMG FMT / EXIF1 / EXIF2 / JFIF / UNDEF / IMG SRC / ../ / DCIM/ / CFG TRM / SRC / <IMG / AUTPRINTMRK`; парсеры `0x103050`, `0x1030d4`, `0x1031a0`, `0x1033dc`, вход `0x10356c` (вызывающий `0x103e70`), финализатор `0x1036d0` (tail-calls из сетевого диспетчера `0x14e76c` и `0x34e014`), отдельный MISC/DCIM-путевой парсер `0x1055e4` (вызывается из USB/пакетного слоя `0x30c64/0x30fa8`).
3. **MP4/MOV metadata** — модуль `0x33xxxx`: `FMT_UtilGetMovieInfo_QT_prev` (`0x3373c4`), таблица atom-имён `moov/avc1/stsd/stsz/stbl/minf…` (`0x85ec97`), литералы `moov`/`mdat`; строки расширений `.WAV/.M4A/.MP3/.MP4/.MOV` (`0x346364…0x346388`) — часть muxer/demuxer-модуля.

`[Статически]` **Автоматического разбора произвольных файлов с SD при boot/insert не найдено**: app entry `0xdbac` вызывает только инициализации/регистрацию обработчиков (`0x2409cc` — реестр file-task типов 1,2,3,4,17,18), ввод/OSD и boot-решение; master/DCF/MP4-парсеры входят из сетевых/USB-запросов (bounded negative, см. §4). Исключение — штатный апдейтер, который в режиме обновления читает `\FIRMWARE.BIN` (известно из task-6).

`[Статически, первые подозрения — проверить в проходе 2]`
* DCF-парсер `0x103050`: длина/указатель из потока (`pointer += 3`, `len -= 3`, затем `0xf6c44`) — не видно проверки нижней/верхней границы в этом окне.
* MP4 box-парсер: арифметика размера box (`sub #8`, `moov/mdat`), нужна проверка «size vs remaining».
* Путь `sprintf("/XIAOYI/MASTER/%s")` в фиксированный буфер `c1514a60` с именем из HTTP-запроса — потенциальное переполнение/траверсал (`../` строка в модуле есть).
* MISC/DCIM-путевой парсер `0x1055e4` строит путь из строки запроса — проверить нормализацию `..`/`\`.

---

## 1. Инвентарь файловых входов SD

| # | Путь/формат | Кто читает | Триггер | Улики |
|---|---|---|---|---|
| 1 | `\FIRMWARE.BIN` | `0x43c8c` (getter `0x127428`→`0x5de178`) | boot/update-режим, `0x12686c` | task-6, [`UPDATER_*`](UPDATER_EXECUTION_RU.md) |
| 2 | `\LENS_FW.lin` | case `0x1549e4` (`0x6b82f2`) | HTTP `UpdateLenFW` | task-6 |
| 3 | `/XIAOYI/MASTER/%s` | task `0x152e80` → `0x24c6c` → handler `0x23fc8`, callback `0x151734` | сетевой/HTTP event `0x14f670` | `0x6b8088`, `0x152f68/6c/70/74` |
| 4 | `/XIAOYI/MASTER/0000000*.JPG` | write-side naming `0x1608a0/0x1608a8/0x1608c0`; master-контейнер | сохранение снимка | строки `.JPG`, `%s%d%s` |
| 5 | DCF/EXIF/DPOF (`EXIF1/EXIF2/JFIF/DCIM/../AUTPRINTMRK`) | парсеры `0x103050/0x1030d4/0x1031a0/0x1033dc`, entry `0x10356c` | сетевой/USB запрос (file info/DPOF) | `0x1020a4…0x102100`, `0x1039d4/0x1039e8` |
| 6 | MISC/DCIM пути | `0x1055e4` | USB/пакетный слой `0x30c64/0x30fa8` | `0x1057f4/0x1057f8` |
| 7 | MP4/MOV (`moov/mdat`, movie info/preview) | `FMT_*` модуль `0x33xxxx` | воспроизведение/стриминг/HTTP | `0x3373c4`, `0x85ec97`, `0x33450c`, `0x3373ec` |
| 8 | File-task типы 1,2,3,4,17,18 | реестр `0x2409cc` → handlers `0x24058c/0x240650/0x2406bc/0x240728/0x240a3c/0x240a60` | регистрация при boot; вызовы при file-операциях | `0x2407e0` API |
| 9 | `\WIFICMD` / `LOG` | **не найден потребитель** | — | строки `0x527c78/0x527c74`, слоты `0x218c8/0x218c4` |
| 10 | Factory `.SDK`-имена (`AUDIOADJ.SDK`, `WIFIDUMP.SDK`, `SHORTPIC.SDK`, `SHORTMOV.SDK`) | **не найден прямой потребитель** | — | `0x5311c4/0x5311d1/0x5311de/0x5311eb` |
| 11 | Debug-файлы `OUT%05x.txt`, `data%d.txt` | **не найден потребитель** (возможен write-side) | — | `0x370800`, `0x3d0350` |
| 12 | `DSC00001.JPG` (DCF object name) | ссылка в `0x32xxxx` (PTP/медиа-листинг?) | USB/PTP | `0x85e939`, ref `0x32f1d0` |

---

## 2. Детали по семействам

### 2.1. Master-файлы `/XIAOYI/MASTER/%s`

`[Статически]` `0x152e80`:

```text
152e80  push {r0,r1,r2,r4,r5,lr}
152e84  ldr r4,[pc] @152f6c = c1514a60      ; dst buffer
152e88  mov r2,r0                            ; имя (arg)
152e8c  ldr r1,[pc] @152f70 = 0x006b8088    ; "/XIAOYI/MASTER/%s"
152e90  bl 0x3fbe1c                          ; форматирование в c1514a60
152e94  ldr r0,[pc] @152f74 = c1515200
152e98  ldr r5,[r0,#0x30]                    ; состояние
152e9c  bl 0x163f40; bl 0x18df70
152ea4  mov r3,r5
152ea8  ldr r5,[pc] @152f68 = 0x00151734     ; callback
152eac  stm sp,{r3,r4,r5}                    ; {state, path, callback}
152eb0  mov r0,sp
152eb4  bl 0x24c6c                            ; файловая задача (12 байт)
```

`[Статически]` Вызывающий — ровно `0x14f670` (сетевой/HTTP event-диспетчер; в том же окне обрабатываются файловые команды). Callback `0x151734` — тот же, что в HTTP-апдейте (HTTP-ответ `200/1513/1508`). `[ГИПОТЕЗА]` это чтение master-файла для сетевого клиента (GetFile/GetFileInfo/превью); имя приходит из запроса.

`[Статически]` **Риск №1:** `0x3fbe1c` — форматирование без видимого предела в буфер `c1514a60`; имя из запроса. Нужно в проходе 2: определить, sprintf это или snprintf; размер `c1514a60`; есть ли ограничение длины имени до вызова.

### 2.2. DCF/EXIF/DPOF metadata (0x1014xx–0x1059xx)

`[Статически]` Строки (в `.text`, рядом):

```
0x1020a4  "IMG FMT"      0x1020ac "EXIF1"    0x1020b4 "EXIF2"
0x1020c4  "JFIF"         0x1020cc "UNDEF"    0x1020d8 "IMG SRC"
0x1020e0  "../"          0x1020f0 "DCIM/"    0x102100 "CFG TRM"
0x1036e8  "SRC"          0x1036ec "<IMG"     0x1039e8 "AUTPRINTMRK"
0x1039d4  "MISC       "  0x1039f8 "DCIM       "
```

`[Статически]` Потребители литералов: `0x103278→0x1020ac` (`EXIF1`), `0x1031c4→0x1020b4` (`EXIF2`), `0x10345c→0x1020f0` (`DCIM/`), `0x103438→0x1020e0` (`../`), `0x1032f0→0x1036d8` (`JFIF`).

`[Статически]` Парсеры:
* `0x103050` (`push {r1,r2,r4,r5,r6,lr}`): вызывает `0x10594c`, `0x354a78`, `0x3074fc`, `0x101494`; сравнивает токены через `0x1902d0` (memcmp); затем `0x103098: ldm sp,{r0,r1}; 0x10309c: add r0,#3; 0x1030a0: sub r3,r1,#3; 0x1030a4: stm sp,{r0,r3}` и `0x1030a8: bl 0xf6c44` — **сдвиг указателя и уменьшение длины на 3 без видимой проверки**, что длина ≥3 и что указатель+payload внутри буфера.
* `0x1030d4`, `0x1031a0`, `0x1033dc` — аналогичные обработчики (найдены как вызываемые из `0x1035b0-0x103630`).
* Вход `0x10356c` (единственный вызывающий `0x103e70` из функции `0x103e08`, которая ищет запись с id `0x35` в таблице `[c1045a0]`); финализатор `0x1036d0` — tail-call из `0x14e76c` (сетевой диспетчер) и `0x34e014`; в `0x1036c0` вызывает `0x751b0` (вероятно, open/close объекта файла).

`[Статически]` Путевой парсер `0x1055e4` (`push {r4,r5,r6,r7,sl,lr}`): использует литералы `0x1057f4→0x1039d4 "MISC"` и `0x1057f8→0x1039e8 "AUTPRINTMRK"`, разбирает строку по кавычкам (`0x22`) и обратным слэшам, вызывает `0x353afc`/`0x1059ac`/`0x10586c`. Вызывающие — `0x30c64/0x30fa8` (USB/packet service), `0x7460c`, `0xc91b8/0xc932c`, `0xebbe8`.

`[Статически]` **Риск №2:** в этом модуле есть строки `"../"` и пути `DCIM/`/`MISC`/`AUTPRINTMRK`; если путь/имя приходит извне, возможны traversal/недостаточная нормализация и работа с длинами из файла без верхней границы. Требует разбора в проходе 2.

### 2.3. MP4/MOV metadata (0x33xxxx)

`[Статически]` `0x3373c4` = `"FMT_UtilGetMovieInfo_QT_prev"`; литерал `0x3373e8 = 0x0085ec97` указывает на таблицу atom-имён `"moov\0avc1\0…stsd\0stsz\0…stbl\0minf…"`; `0x337184` и `0x337288` загружают этот указатель. `moov` (`0x33450c`) и `mdat` (`0x3373ec`) — литералы в muxer/demuxer-модуле. Расширения записи: `.WAV/.M4A/.MP3/.MP4/.MOV` (`0x346364…0x346388`), рядом строка `MP4Record_CacheMaker_Header`.

`[Статически]` **Риск №3:** разбор `moov/mdat`/box-size — классическое место доверия 32-битному размеру из файла; в окне `0x3373a0` видно `sub r0,r0,#8` и htonl-подобные преобразования. Проверить в проходе 2: есть ли `size >= 8`, `size <= remaining`, обработка `size==0/1` (extended size), переполнение при `offset += size`.

### 2.4. File-task реестр `0x2409cc`

`[Статически]` `0x2409cc` регистрирует шесть обработчиков через `0x2407e0(handler, id)`:
ids `3,2,1,4,17,18` → `0x24058c/0x240650/0x2406bc/0x240728/0x240a3c/0x240a60`. Это реестр типов файловых операций (get/put/delete/thumb и т.п.), а **не** скан карты. `[ГИПОТЕЗА]` часть этих типов соответствует HTTP/USB-командам `GetFileList/GetFileInfo/GetFile/DeleteFile/UploadML`.

---

## 3. Boot/insert: что реально разбирается без пользователя

`[Статически]` App entry `0xdbac` (полный список прямых вызовов): `0xf670, 0x191b78, 0xf5508, 0x2f581c, 0xe368, 0xdf98, 0x311e58(0x63/0x50), 0x2409cc, 0x240448, 0xdd10, 0x317234, 0x1955d0, 0x2f5a14, 0xe51d8, 0xdfcc, 0x310f74, 0xe038, 0xe0e8, 0xdfa00, 0x2fd534, 0xf55cc, 0x356534, 0xdd54, 0xdd38, 0x316b14, 0x2a98, 0xf3fc, 0xdc9c, 0x1fea8`.
— среди них **нет** `0x152e80/0x1030xx/0x10356c/0x1055e4/0x337184/0x337288`: master/DCF/MP4-парсеры не вызываются на boot напрямую (bounded negative).

`[Статически]` `0x2409cc` — регистрация шести file-task обработчиков; `0x1fea8` — установка флага; `0x240448` — операция над таблицей file-задач (не скан). `[ГИПОТЕЗА]` чтение SD-файлов начинается по запросу (HTTP/USB/playback) либо в режиме обновления (`\FIRMWARE.BIN`).

`[Статически]` Positive control для «нет потребителя»: известный `\FIRMWARE.BIN`-getter `0x127428` имеет ровно 3 вызова (`0x43cc0/0x1266d0/0x1267a8`), а строки `\WIFICMD`/`.SDK`/debug-файлов — ноль `ldr`-потребителей; метод чувствителен.

---

## 4. Что осталось unresolved (для прохода 2)

1. **DCF/EXIF-парсер**: точные проверки длин/смещений (`0x103050` и родственники; helper `0x1013ec`, `0x101494`, `0x1018ac`), нижняя/верхняя граница, что именно берётся из файла (2-байтные длины?).
2. **MP4 box-парсер**: проверки `size/offset` из файла, `moov/mdat`, `FMT_UtilGetMovieInfo_QT_prev`; вход — playback/streaming (пользовательский) или boot.
3. **Путь `/XIAOYI/MASTER/%s`**: `0x3fbe1c` (sprintf?), размер `c1514a60`, ограничение имени; исключение `..`/`\`.
4. **MISC/DCIM path parser `0x1055e4`**: нормализация, длина, что приходит извне.
5. **Классификация file-task ids 1,2,3,4,17,18** и их связь с HTTP/USB командами.
6. **`DSC00001.JPG`** в `0x32f1d0` — PTP/media-listing? проверить, читает ли он файл с SD.

---

## 5. Критика собственного вывода

1. `[Статически]` Строковый инвентарь не доказывает, что каждый найденный путь реально используется: часть строк может быть мёртвым кодом/каталогом OSD. Для ключевых входов я привёл потребителей (`ldr`-сайты), для `\WIFICMD`/`.SDK`/debug — наоборот, потребителей не нашёл; это ограниченные отрицательные результаты.
2. `[Статически]` «Нет boot-скана» — отрицание в пределах прямых вызовов `0xdbac` и известных регистраций; косвенные вызовы (callback/очередь/задача) не исключены.
3. `[ГИПОТЕЗА]` Триггеры (HTTP/USB/playback) для master/DCF/MP4-парсеров выведены по вызывающим адресам (`0x14f670`, `0x30xxx`, `0x14e76c`), но не подтверждены runtime.
4. `[Статически]` Названия «DCF/EXIF/DPOF» — интерпретация по строкам (`EXIF1/EXIF2/JFIF/DCIM/AUTPRINTMRK`); формат контейнера не восстановлен.
5. `[Проверено на камере: нет]` Ничего не проверено; ничего не писалось на карту/прибор.

---

## 6. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-sd-first-pass.py    # 21 check, 0 fails, exit 0

arm-none-eabi-objdump -D --start-address=0x152e80 --stop-address=0x152f90 /tmp/m1elf/text.elf  # master-file task
arm-none-eabi-objdump -s --start-address=0x6b8060 --stop-address=0x6b80a0 /tmp/m1elf/rodata.elf # /XIAOYI/MASTER/%s
arm-none-eabi-objdump -D --start-address=0x103050 --stop-address=0x1030d4 /tmp/m1elf/text.elf  # DCF parser
arm-none-eabi-objdump -D --start-address=0x10356c --stop-address=0x1036d8 /tmp/m1elf/text.elf  # DCF entry
arm-none-eabi-objdump -D --start-address=0x1055e4 --stop-address=0x105700 /tmp/m1elf/text.elf  # MISC/DCIM parser
arm-none-eabi-objdump -D --start-address=0x337184 --stop-address=0x3372c0 /tmp/m1elf/text.elf  # movie info
arm-none-eabi-objdump -D --start-address=0x2409cc --stop-address=0x240a24 /tmp/m1elf/text.elf  # file-task registry
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
