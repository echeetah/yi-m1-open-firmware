# REA-проход 1: USB — бэкенды/режимы, control-запросы, дескрипторы, SCSI/PTP vendor

Дата: 2026-10-24. Второй независимый агент (`ipl-auditor`), задача `task-10` (направление 2). Только статический
анализ, камера недоступна. Источники — `derived/trusted/{text,rodata,data}.decompressed` (SHA-256:
text `d4473ea2…df65`, rodata `128e19ea…fea`, data `0938ef22…71a4`), только чтение. Декодер — Capstone 5.0.7
(ARM, линейный декод с ресинхронизацией); GNU objdump 2.46.1 — только как вторая реализация на окнах без
`BX/BLX` (у него подтверждённый баг декодирования `BX/BLX`-регистра, см. [REA_IPL_OWN_VERIFY_FIRST_PASS_RU.md](REA_IPL_OWN_VERIFY_FIRST_PASS_RU.md)).
Глобальная перепись литералов: 1 104 821 декодированная ARM-инструкция, все `ldr rX,[pc,…]` разрешены.
Каждый вывод помечен `[Статически]` / `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

## 1. Положительный контроль

`[Статически]` Диспетчер `0x2fe034` найден и декодирован: `10402de9 push {r4,lr}`; вызовы `0x311b54`,
`0xe144`, два `0x3eafd4`; выбор класса на `0x2fe07c–0x2fe09c`. Литералы в пуле `0x2fe484…0x2fe49c`
подтверждены побайтово:

| Литерал | Значение | Смысл |
|---|---:|---|
| `0x2fe484` | `0x30f9a4` | class-handler режима 4 |
| `0x2fe488` | `0x3047fc` | class-handler режима 5 |
| `0x2fe48c` | `0x30b958` | class-handler режима 9 |
| `0x2fe490` | `0x2ff020` | generic-control callback |
| `0x2fe494` | `0x2ff0e4` | generic-status callback |
| `0x2fe468` | `0xc1461854` | текущий mode (RAM/BSS) |
| `0x2fe470` | `0xc1461858` | event/status |
| `0x2fe474` | `0xc159c748` | gate (per 292-й проход) |
| `0x2fe46c` | `0x0085d530` | rodata-таблица PTP DeviceInfo/дескрипторов |
| `0x2fe4a4` | `0xc09df9f0` | `.data`-структура default identity/PTP-таблиц |

`[Статически]` Кросс-проверка callers (ARM `BL`, весь `.text`): `0x2fe034 ← 0x2fe17c`;
`0x2fe100 ← {0xb4d04 (запрос mode 5), 0xe6ff0, 0xe7280, 0x1255f8}`;
`0x2fe1c0 ← {0x8da1c, 0xb48d4, 0xb4e04, 0xe56f8, 0xe73b4, 0x2fe698}`.

## 2. Полная карта бэкендов/режимов

### 2.1 Диспетчер `0x2fe034`

`[Статически]` После `subs r1,r4,#4` / `subs r1,r1,#1` / `cmp r1,#3` выбирается ровно три class-handler'а:

```
mode 4 -> 0x30f9a4   (Mass Storage, BOT/SCSI)
mode 5 -> 0x3047fc   (PTP/MTP)
mode 9 -> 0x30b958   (см. §3 — UVC-подобный class-контроль)
иначе  -> r3 = 0 (class-handler не регистрируется)
```

Затем `0x2fe528` кладёт тройку `(0x2ff020, 0x2ff0e4, class_handler)` в стековый блок, и цепь
`0x3fee58 → 0x3eaf6c → 0x42c798 → 0x2ec4d8` регистрирует их в runtime-слотах `0xc14615d8`, `0xc14615ec`,
`0xc14615d0` (согласуется с 293-м проходом). `[Статически]` **Отдельного DFU/flash/service-бэкенда в
диспетчере нет**; единственный «лишний» бэкенд вне `{4,5,8}` — режим 9 (`0x30b958`).

### 2.2 Жизненный цикл режимов

`[Статически]` `0x2fe100` (set-mode): сохраняет mode в `0xc1461854`; для mode `0x11` — отдельная ветка
(`0x2fe50c/0x317204/0x2fdf38/0x2fe4f0`); для остальных — gate `[0xc159c748]!=1` ведёт прямо к `0x2fe034`,
а при `==1` обязательны `0x2fe50c/0x2fe4f0/0x309f88`. Далее `0x2fe1c0(mode)`:

```
mode 4 : 0x30f954 (stop) / 0x30f904 (start)
mode 5 : 0x2ff564(5) + события 0x3eaf6c
mode 8 : 0x309d40 / 0x309d5c / 0x310898
mode 0x12: 0x309cf8
default: 0x2fea04 (default USB-init)
```

`[Статически]` `0x2fdf80` (start): 4→`0x30f904`; 5→`0x2ff564(5)`; 8→сообщения `(8,0x2a)` с литералами
`0x100/0x102` и `0x310cd0`; 0x12→`0x309cf8`; default→`0x2fea04`. `0x2fe258` (event→backend): 4→`0x30f960`,
5→`0x3040dc`, иначе→`0x310898(3)`.

`[Статически]` `0x2fe594` — обработчик команд 1…7 (r5 из `0x42cbbc()`, r4=mode). Jump-table
`0x2fe5e0: add r1,pc,#4; ldrb r1,[r1,r0]; add pc,pc,r1,lsl #2`, байты таблицы `0x2fe5ec`: `02 0b 14 19 1c 01 01`.
Кейсы: cmd1→`0x2fe5f8` (`0x192b80`, `0x3eaf6c`, при mode≤8 `0x309d5c`, `0x3eb020`); cmd2→`0x2fe61c`
(`0x2fdf78(1)`, `0x2fe9e4`, `0x2fe258(mode)`, `0x3eb014`); cmd3→`0x2fe640`; cmd4→`0x2fe654`→`0x2fe534`;
cmd5→`0x2fe660` (`0x310898`); cmd6/7→возврат в цикл; cmd>7→`0x2fe674`. **Скрытых кейсов «flash/DFU/erase»
в этой таблице нет** — только start/stop/notify текущего mode.

`[Статически]` Проверенные живые факты согласуются с кодом: mode-зависимая идентичность (см. §4) даёт
`0x2dbd/0x012e` для **любого mode>4**, а `0x2dbd/0x0001` — для mode 0/1/3.

## 3. USB control-запросы

### 3.1 Mass Storage `0x30f9a4`

`[Статически]` `0x30f9ac: ldrb r0,[r5,#1]` (bRequest из setup-пакета в r5); `0x30f9b0: subs r0,r0,#0xfe;
0x30f9b4: beq 0x30fa08` — обработка **GET_MAX_LUN (0xfe)** отдельной ветвью: проверяются `wValue`/`wLength`
(`ldrh r0,[r5,#2]`, `ldrh r0,[r5,#6]`), затем один байт пишется в буфер ответа (`strb r0,[r6]`) и вызывается
`0x42c950`. Вторая ветка (`0x30f9c0…`) — остальные class-запросы (включая 0xff BULK_ONLY_RESET; точная
семантика — проход 2). Ошибка → `mvn r4,#0` и `0x11b98`.

### 3.2 PTP `0x3047fc`

`[Статически]` `0x30480c: ldrb r2,[r7,#1]` (bRequest). Точный dispatch:

```
0x304814 subs r2,r2,#0x64 ; blo 0x304834 (bRequest<0x64)
0x30481c beq 0x30483c     ; 0x64
0x304820 subs r2,r2,#2    ; r2 = bRequest-0x66
0x304824 blo 0x304850     ; 0x65
0x304828 beq 0x304898     ; 0x66
0x30482c cmp r2,#1 ; beq 0x3048c8 ; 0x67
```

То есть PTP class-запросы **0x64–0x67** обрабатываются именно здесь (единственный PTP control-surface);
`bRequest<0x64` уходит в `0x304834` (прочие/стандартные). PTP bulk-операции — отдельно (§4.4).

### 3.3 UVC-подобный бэкенд mode 9 `0x30b958`

`[Статически]` `0x30b960: ldrb r0,[r5,#1]` (bRequest). `0x30b964: subs r0,r0,#1; beq 0x30b998`;
`0x30b96c: subs r0,r0,#0x80; cmp r0,#6; bhi reject` → принимаются **bRequest 0x81…0x87** →
`0x30b978: 0xe5208; 0x30b848;` далее `0x30fa60/0x42c950`. Это ровно набор class-запросов UVC
(SET_CUR/GET_CUR/GET_MIN/GET_MAX/GET_RES/GET_LEN/GET_INFO). Хелпер `0x30b848` диспетчеризует по
`wValue`/`wIndex` и вызывает camera/stream-хелперы `0x30b32c/0x30b684/0x30b758/0x30ba60`.
`[Статически]` Статические UVC-дескрипторы подтверждают класс: rodata `0x85d8ec` — `0d 24 01 10 01 27 00 e8 03 00 00 01 01`
(CS_INTERFACE, VC header), `0x85d930` — `0e 24 01 …`; строка `"Digital Camera"` лежит в rodata `0x85eb24`.
**Вывод: mode 9 — это UVC**, а не mode 8. Mode 8 (`0x309d40/0x309d5c/0x310898`) — отдельный
storage/media-lifecycle путь; его точная роль — проход 2.

### 3.4 generic-зарегистрированные callback'и `0x2ff020` / `0x2ff0e4`

`[Статически]` `0x2ff020`: `r2=(arg>>8)&0xff; r3=arg&0xff; r1=r2-1; if r1>6 → error`; jump-table
`0x2ff060` (7 байт `01 16 19 1f 0f 0c 16`). Кейсы: 1→`0x2ff068` (чтение байта из `[0xc1461d00]`-буфера),
2/7→`0x2ff0bc` (`0x2fee38`), 3→`0x2ff0c8` (`0x2fedc4`), 4→ошибка `0xb137c`, 5→`0x2ff0a0` (чтение буфера+0x14),
6→`0x2ff094` (чтение буфера+0x14). `[ГИПОТЕЗА]` Это компактный read/get-протокол (номер команды в старшем
байте, индекс в младшем); вызовов flash/erase/RAM-write в кейсах нет. `0x2ff0e4` возвращает статус 0…3
по битам `#0x20/#0x40` generic-таблицы.
`[Статически]` Стандартный диспетчер `bRequest` (GET_DESCRIPTOR/SET_CONFIGURATION/SET_INTERFACE) в этом
проходе ещё не локализован точно; он обслуживает объект конфигурации `0xc159c754` (см. §4.2) — это задача прохода 2.

## 4. Идентичность и дескрипторы

### 4.1 Runtime-структура identity в `.data` `0xc09df9f0`

`[Статически]` По умолчанию: `ff ff ff ff | 6b 29 fe ff | 00 01 00 00 | ff…` → `idVendor=0x296b`,
`idProduct=0xfffe`, `bcdDevice=0x0001`. Эта структура **патчится в runtime**:
`0x2fe424` (tail `0x2feba0`) читает `ldrh [struct+0/+2/+4]` и пишет в `0xc09df9f4/0xc09df9f6/0xc09df9f8`,
затем строит UTF-16LE string-дескрипторы (тип 3) в буфере `0xc1461964` (`0x2feafc`: bLength=2·len+2,
bDescriptorType=3, UTF-16LE; длина ≤0x7e).

### 4.2 Сборщик дескрипторов `0x1098c0`

`[Статически]` Ключевые инструкции:

```
0x109914 memset(sp,0,0x60)
0x109920 strh #0x100,[sp,#4]          ; bcdDevice
0x109928 bl 0x1275a0 ; strh r0,[sp]   ; idVendor   (getter 0x1275a0 = 0x2dbd)
0x109930 r0=mode(from 0xb3f04) ; bl 0xb4d1c ; strh r0,[sp,#2] ; idProduct
0x10993c bl 0x1275a8 ; memcpy(sp+6,…) ; manufacturer string ("YI")
0x1099bc bl 0x2fe424                  ; зарегистрировать identity (→0x2feba0)
0x1099c0… build config packet в sp+0x180 из 9- и 0x11-байтного шаблонов
```

`[Статически]` **PID-геттер `0xb4d1c`** — ключ к живым фактам:

```
cmp r0,#4
ldrhi r0,[0xb4da0]      ; =0x0000012e  → ASDK00 для любого mode>4
иначе jump-table 0xb4d34: 01 04 02 04 03
  mode 0,1,3 → 0x55a8 = 0x0001 (YI-M1)
  mode 2,4   → 0xf880 = 0x0000
```

`[Статически]` VID-getter `0x1275a0` возвращает `0x2dbd` (литерал `0x12762c = 0x00002dbd`); строки
`"YI"`/`"YI-M1"` — getters `0x1275a8/0x1275b0/0x1275b8` (rodata `0x619c4e/0x619c51/0x619c57`).
**Статического дескриптора с `idVendor=0x2dbd` нигде нет:** точный поиск 4-байтных `bd 2d 01 00` и
`bd 2d 2e 01` по трём доверенным секциям даёт 0 попаданий. YI-M1/ASDK00-дескрипторы собираются в runtime
из getter'ов и default-шаблонов, поэтому живая идентичность не видна в статике напрямую.

### 4.3 Default-шаблоны дескрипторов (rodata)

`[Статически]` Блоб около `0x85d530` (VMA rodata):
`0x85d534` — 18-байтный device descriptor: `12 01 00 02 ff ff ff 40 6b 29 fe ff 00 01 01 02 03 01`
(bcdUSB `0x0200`, class/sub/proto `ff/ff/ff`, maxpkt0 `0x40`, VID `0x296b`, PID `0xfffe`, bcdDevice `0x0100`,
iM=1,iP=2,iSer=3,numCfg=1). Шаблон интерфейса/эндпойнтов `0x85d548`:
`09 04 00 00 02 ff ff ff 00` (vendor-specific IF, 2 EP), `07 05 01 02 40 00 00` (EP1 OUT bulk 64),
`07 05 82 02 40 00 00` (EP2 IN bulk 64), `07 05 83 03 40 00 64` (EP3 IN interrupt 64, interval 100);
device qualifier `0a 06 00 02 ef 02 01 40 01` (class `0xef` Misc/IAD); config `09 02 20 00 01 01 00 c0 01`
(wTotalLength 0x20, 1 IF, attrs 0xc0, maxpower 1); Microsoft OS строка `microsoft.com: 1.0;` рядом.
UVC-набор: `0x85d8ec` и `0x85d930` (CS_INTERFACE), строка `"Digital Camera"` `0x85eb24`.
`[Статически]` Объект конфигурации `0xc159c754` в BSS (в файле нули) строится `0x2fea04`:
копирует `0x14` байт из `0x85d534` в `+0x28`, `0x0c` из `0x85d548`, заполняет `+0x3c/+0x40/+0x44/+0x54/+0x58/+0x60/+0x6c`.

### 4.4 PTP/MTP-поверхность

`[Статически]` `.data`-таблица `0xc09df9f0` (после header'а) — пары `(opcode, handler)`:
property-коды `0x5001→0x304424`, `0x5011→0x304448`; операции `0xdc01→0x308b6c`, `0xdc02→0x308b9c`,
`0xdc03→0x308ba8`, `0xdc04→0x308bd8`, `0xdc07→0x308be4`, `0xdc0b→0x308c10`, `0xdc41→0x308c1c`,
`0xdc44→0x308c28`, `0xdc81→0x308c4c`, `0xdc82→0x308c70`, `0xdc83→0x308c94`, `0xdc84→0x308ca0`,
`0xdc86→0x308cac`, `0xdc87→0x308cd0`, `0xdc88→0x308cdc`, `0xdc89→0x308ce8`, `0xde93→0x308d14`,
`0xde94→0x308d34`, `0xde97→0x308d58`, `0xde9a→0x308d78`, `0xde9b→0x308d80`, `0xde9c→0x308da4`,
`0xdcd3→0x308dc8`, `0xd406→0x3094a8`, `0xd407→0x3094c4`.
Проверенные хендлеры `0x308b6c/0x308b9c/0x304424/0x3094a8` пишут PTP property-descriptor-структуры
(`strh` type/subtype/flag, поля в буфер вызывающего) — без записи во flash/RAM-карту (полный аудит — проход 2).
`[Статически]` В rodata-таблице DeviceInfo (`~0x85d5xx`) перечислены SupportedOperations `0x1001…0x101b`
плюс vendor `0x9801/0x9802/0x9803/0x9805`; SupportedEvents `0x3001…`; ResponseCodes `0x4001…0x400c`;
DeviceProperties `0x5001/0x5011/0xd405/0xd406/0xd407`; форматы `JPG/WAV/MRK/JFI/MP4`.

## 5. SCSI поверхность (Mass Storage)

`[Статически]` BOT-парсер CBW `0x30be54` (вызывается из `0x30c150`, `0x30c240`, `0x30cb80`, `0x30f96c`):
составляет первые 4 байта CBW и сравнивает с литералом `0x30c998 = 0x43425355` («USBC»); несовпадение → `-1`.
Затем `0x30bed4: ldrb r0,[r1,#0xf]` — `CBWCB[0]` (CDB-опкод), сохраняется в `0xc14cb34a`, и далее фильтр
над `CDB[0]` (`0x30bee0–0x30bf08`, включая проверки диапазонов `0x50–0x55`/`0xA3` — точная семантика
vendor-фильтра — проход 2). CSW собирается `0x30bf70–0x30bf94`: `55 53 42 53` («USBS») + tag + residue + status.
BOT state-machine `0x30c110`: `ldrsh r1,[state]; cmp r1,#5; jump-table 0x30c144` (6 состояний), вызывается
из `0x310xxx` (READ/WRITE/… helpers). **Статически видимого отдельного диспетчера vendor-CDB 0xC0–0xFF
пока не найдено**; единственное место фильтрации CDB[0] — `0x30be54`. Полная карта CDB-команд — проход 2.

## 6. Что доступно без тача (по статике)

1. `[Статически]` Идентичность: YI-M1 `2dbd/0001` для mode 0/1/3; **ASDK00 `2dbd/012e` для любого mode>4**
   (PID-getter `0xb4d1c`) — согласуется с живым «кабель при включении → ASDK00/0x012e», если boot-путь
   оставляет mode>4.
2. Mass Storage (mode 4): class-запрос **GET_MAX_LUN 0xfe** (`0x30f9a4`), BOT/SCSI.
3. PTP (mode 5): class-запросы **0x64–0x67** (`0x3047fc`); PTP/MTP операции, включая vendor `0x9801/2/3/5`
   и custom `0xdcxx/0xdexx/0xd4xx` (хендлеры `0x308xxx`, `0x3094xx`).
4. UVC (mode 9): class-запросы **0x81–0x87** + bRequest 1 (`0x30b958`), camera/stream-хелперы.
5. generic-контроллер `0x2ff020`: 7 небольших read/get-команд.

`[ГИПОТЕЗА]` Скрытого DFU/flash/RAM-write USB-бэкенда или запроса пока не видно; наиболее перспективные
для «сервиса» без тача — vendor-PTP opcodes `0xdcxx/0xdexx` и generic-callback `0x2ff020`, их семантику
нужно закрыть в проходе 2.

## 7. Открыто (проход 2)

1. Стандартный диспетчер `bRequest` (GET_DESCRIPTOR/SET_CONFIGURATION/SET_INTERFACE) и где маршрутизируются
   vendor-запросы (`bmRequestType bit7=1`) — точный адрес/таблица.
2. Полная карта SCSI CDB (READ/WRITE/INQUIRY/…) и точная семантика vendor-фильтра `0x30be54` (0x50–0x55/0xA3);
   есть ли vendor-CDB, пишущие flash/карту.
3. Mode 8 vs mode 9: что именно делает `0x309d40/0x309d5c/0x310898`; семантика mode 0xd/0x11/0x12.
4. Полный аудит хендлеров `0xdcxx/0xdexx` (доходят ли до записи файлов/NAND), полный набор UVC
   дескрипторов/alt-settings `0x85d8ec…0x85eb40`.
5. Семантика generic-команд `0x2ff020` (кто и с какими bRequest их вызывает).

## 8. Критика собственного вывода

1. `[Статически]` Линейный декод по областям, а не полный рекурсивный обход: код, достижимый только через
   косвенные указатели, мог не попасть в выборку. Смягчение: ключевые функции найдены по литералам/таблицам
   и подтверждены адресно; callers собраны глобальным `BL`-сканом.
2. `[Статически]` Литеральный скан разрешает только явные `ldr rX,[pc,…]`; вычисляемые адреса (base+offset)
   могли укрыть потребителей identity-структур. Поэтому «дескриптор собирается в runtime» — вывод по
   отсутствию статического `bd 2d` + наличию getter'ов, а не по полной трассе.
3. `[ГИПОТЕЗА]` UVC для mode 9 определён по набору class-запросов `0x81–0x87` и статическим CS_INTERFACE
   дескрипторам; это сильное, но косвенное отождествление — точный mode→interface mapping требует runtime.
4. `[ГИПОТЕЗА]` Отсутствие «flash/DFU»-кейсов — вывод по проверенным таблицам (`0x2fe594`, `0x2fe034`,
   `0x2ff020`) и выборочным хендлерам; полный аудит `0xdcxx/0xdexx` ещё не сделан.
5. `[Проверено на камере: нет]` Ни один запрос не наблюдался на устройстве; выводы — о коде, не о поведении.

## 9. Evidence

* [evidence/rea-usb-service-first-pass.json](../evidence/rea-usb-service-first-pass.json) — identity, SHA
  входов, литералы/глобалы, карта диспетчера/режимов, class-запросы, дескрипторы, PTP/SCSI поверхность,
  ограничения и открытые пункты.
