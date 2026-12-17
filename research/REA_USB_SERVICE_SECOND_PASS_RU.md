# REA-проход 2: USB — стандартный setup-диспетчер, vendor-запросы, vendor-CDB 0xF8, UVC-дескрипторы

Дата: 2026-10-24. Второй независимый агент (`ipl-auditor`), задача `task-10`, продолжение
[REA_USB_SERVICE_FIRST_PASS_RU.md](REA_USB_SERVICE_FIRST_PASS_RU.md). Те же входы (SHA-256 `.text/.rodata/.data`
в evidence), только чтение, Capstone 5.0.7, камера недоступна. Теги: `[Статически]` / `[ГИПОТЕЗА]` /
`[Проверено на камере: нет]`.

**Итог прохода 2:** найден полный стандартный setup-диспетчер и маршрутизация standard/class/vendor;
vendor-control-запросы на сохранённом образе не имеют side effects (единственный принимаемый `bRequest=0xB0`,
статически пустой); vendor SCSI CDB — ровно `0xF8` с субкомандой в `CDB[3]`; все PTP-vendor-опкоды
`0xdcxx/0xdexx/0xd4xx` — «property-filler» без NAND/flash; UVC- и Mass-Storage-дескрипторы лежат статически
в rodata. Скрытого DFU/flash-сервиса в USB-слое не найдено.

## 1. Маршрутизация control-запросов (standard / class / vendor)

`[Статически]` Точка входа `0x2ec280`: `ldrb r0,[0xc14615c8]; and r0,#0x60` и три ветки:

| `state&0x60` | Переход | Что делает |
|---|---|---|
| `0x00` | `0x2ec2f8` | стандартный setup-диспетчер (ниже) |
| `0x20` | `0x2ec2c0` | class-specific: `r2=[0xc14615d0]` (слот, зарегистрированный `0x2fe034` — `0x30f9a4/0x3047fc/0x30b958`); вызов `blx r2` с `r0=[0xc14615d4]` (setup-пакет), `r1`=state byte |
| `0x40` | `0x2ec2ec → 0x2ec3ec` | vendor: читает `[0xc14615c9]`; **принимается только `bRequest==0xB0`** → `bl 0x2ec3e8` (статически `bx lr`, т.е. no-op); любой другой vendor-запрос → `0x2ecd70` (STALL) |
| `0x60` | `0x2ecd70` | STALL |

### 1.1 Стандартный диспетчер `0x2ec2f8`

`[Статически]` `r5 = 0xc14615c8` (state-блок), `ldrb r0,[r5,#1]` = код запроса; далее цепочка
`subs/subsne` даёт **точное соответствие USB 2.0 Table 9-4**:

| bRequest | Обработчик |
|---|---|
| 0,1,3,5,8,9,10 | `0x2ec38c` → общий путь `0x2ece94` (GET_STATUS/CLEAR_FEATURE/SET_FEATURE/SET_ADDRESS/GET_CONFIGURATION/SET_CONFIGURATION/GET_INTERFACE) |
| **6 GET_DESCRIPTOR** | `0x2ec340`: `r3=[0xc14615d8]`; если 0 → STALL; `ldrh r2,[setup+2]` (wValue); `blx r3`; длина ответа ограничивается `wLength` (`[setup+6]`); отправка `0x2edd28` |
| **11 SET_INTERFACE** | `0x2ec3a4`: `wIndex`/`wValue` → `0x2ece2c` |
| 2,4,7,>11 | `0x2ecd70` (STALL) |

`[Статически]` Слот `0xc14615d8` — это callback, зарегистрированный самим диспетчером `0x2fe034`
(`r1=0x2ff020`). То есть **GET_DESCRIPTOR обслуживается `0x2ff020`**, и class-handler не может его
перехватить. `0x2ff020` диспетчеризует по типу дескриптора `(wValue>>8)&0xff` (таблица `0x2ff060`:
`01 16 19 1f 0f 0c 16`): 1 DEVICE→`0x2ff068` (буфер `0xc1461d00`), 2 CONFIG→`0x2ff0bc→0x2fee38`
(сборка config-дескриптора обходом интерфейсов/эндпойнтов), 3 STRING→`0x2ff0c8→0x2fedc4`,
5→`0x2ff0a0`, 6 DEVICE_QUALIFIER→`0x2ff094`, 7 OTHER_SPEED_CONFIG→`0x2ff0bc→0x2fee38`, 4→ошибка.
`0x2ff0e4` (слот `0xc14615ec`) — статус-callback, возвращает 0…3 по флагам generic-таблицы.

`[Статически]` **Итог по vendor-control:** на сохранённом образе нет ни одного vendor-запроса
(`bmRequestType` type=2, т.е. `state&0x60==0x40`) с эффектом, кроме `bRequest 0xB0`, который «принимается
без действий». Запросов чтения/записи RAM, flash, erase, reset, смены режима, DFU в этой ветке нет.
Это закрывает основную гипотезу о скрытом сервисном контроле.

## 2. Mass Storage: class-запросы и vendor CDB

`[Статически]` `0x30f9a4` обрабатывает только два class-запроса:
`0xfe GET_MAX_LUN` (ветка `0x30fa08`: проверяет `wValue`/`wLength`, возвращает 1 байт через `strb`) и
`0xff BULK_ONLY_RESET` (ветка `0x30f9c0`: проверки `wValue/wLength`, reset через `0x42c9c4/0x148f98`).
Остальные → `0x30fa4c` (ошибка/-1).

`[Статически]` **Vendor CDB определён точно.** Пре-парсер CBW `0x30be54`:

```
0x30be9c-0x30bec8  compose first CBW word; cmp [0x30c998]=0x43425355 ("USBC"); mismatch -> -1
0x30bed4           ldrb r0,[r1,#0xf]        ; CBWCB[0] -> 0xc14cb34a
0x30bee0           and r2,r0,#0xf0; cmp r2,#0xf0; bne 0x30c048   ; не 0xF0-класс -> status 0 (не vendor)
0x30beec           subs r0,r0,#0x50
0x30bef0           subs r0,r0,#5             ; r0 = opcode-0x55
0x30befc           cmp r0,#0xa3; bne 0x30c048 ; 0xF8-0x55=0xA3 -> только 0xF8
0x30bf04           ldrb r0,[r1,#0x12]         ; CBWCB[3] = субкоманда -> 0xc14cb34b
0x30bf10           status=1
```

`[Статически]` **Единственная vendor-CDB — опкод `0xF8`; субкоманда — `CDB[3]`** (`0x30bf04`), направление
(read/write) кодируется битом 7 субкоманды (читатели `0x30cb04`/`0x30c1a8`: `tst #0x80`). Остальные
CDB-опкоды возвращают status 0 и идут стандартным путём BOT (`0x30c110` state-machine, 6 состояний,
таблица `0x30c144`; обработчики команд — в `0x310xxx`). Парсер сам никаких записей в NAND/flash не делает.
`[ГИПОТЕЗА]` Субкоманды `0xF8` — это, вероятно, сервисный/диагностический канал (единственный vendor-CDB),
но их семантика реализуется в `0x310xxx` и в этом проходе закрыта лишь частично.

## 3. Дескрипторы: статические UVC и Mass Storage наборы

`[Статически]` Полный обход blob'а в rodata (VMA):

* **UVC-композит (mode 9)** с `0x85d8c0`:
  `09 02 9c 00 02 01 00 c0 32` (config, wTotalLength `0x9c`, 2 интерфейса),
  `09 07 00 00 02 01 00 c0 32` (other-speed config),
  `08 0b 00 02 0e 03 00 02` (IAD: class `0x0e` video, subclass 3, 2 IF),
  `09 04 00 00 01 0e 01 00 02` (IF0 VideoControl),
  `0d 24 01 10 01 27 00 e8 03 00 00 01 01` (CS_INTERFACE VC header, bcdUVC `0x0110`, clk 1000, 1 stream),
  `11 24 02 01 …` (input terminal camera), `09 24 03 02 …` (output terminal),
  `07 05 83 03 40 00 0b` (EP3 IN interrupt 64/11), `05 25 03 00 00` (CS_ENDPOINT),
  далее IF1 VideoStreaming + CS_INTERFACE-формат/frame-дескрипторы + bulk-эндпойнты `07 05 01 02…`/`07 05 82 02…`,
  `0a 06 00 02 00 00 00 40 01 00` (device qualifier).
* **Mass Storage (mode 4)** с `0x85da04`: `09 02 20 00 01 01 00 c0 01` (config),
  `09 04 00 00 02 08 06 50 00` — **interface class 0x08/subclass 0x06/protocol 0x50**, что в точности
  совпадает с живым фактом «класс 08/06/50»; эндпойнты bulk и other-speed config.
* `[Статически]` В статических дескрипторах **нет дополнительных debug/flash-интерфейсов**: UVC даёт
  1 VC + 1 streaming IF, Mass Storage — 1 IF; alternate setting'и — только штатные UVC (alt 0/…).
  Runtime-сборщик `0x1098c0` добавляет только identity/config-пакет (VID/PID + строки), не новые интерфейсы.

## 4. Режимы и кто их ставит

`[Статически]` Уточнённые setter'ы:

* `b4cf0(request)`: `→0x2fe100(request)`; прямые вызовы с `r0=4` — `0xb19c4`, `0xc19fc`; boot/ASDK-линия
  передаёт 5 (проходы 292/295).
* `mov r0,#0x12 → 0x2fe100` — `0xe6fec/0xe6ff0` и `0xe727c/0xe7280`: **mode 0x12 = default USB init** (`0x2fea04`).
* `mov r0,#0x11 → 0x2fe100` — `0x1255f4/0x1255f8`: **mode 0x11 = специальный путь** (`0x2fe50c, 0x317204,
  0x2fdf38, 0x2fe4f0`; `0x2fdf38` читает property 0x29 и signed-байты таблицы `0x85d530` `00 f5 f4 f3`).
* mode 8 (`0x309d40/0x309d5c/0x310898`) — state-machine над BSS-структурой `0xc159c8d4`
  (state `+0xc`, mode `+0x10`, поля `+0x14/+0x18`), постит события через `0x2fe740`; class-control-запросов
  не имеет — это media/storage-lifecycle, не control-surface.
* mode 9 — UVC (см. §3 и проход 1).

## 5. PTP vendor-опкоды: аудит

`[Статически]` Все 25 хендлеров из `.data`-таблицы `0xc09df9f0` (`0x308b6c…0x3094c4`, опкоды
`0xdc01…0xdc89`, `0xde93…0xde9c`, `0xdcd3`, `0xd406/0xd407`, свойства `0x5001/0x5011`) — **2–12 инструкций,
ноль вызовов `bl/blx`**: только заполнение PTP property-descriptor-структур (тип/подтип/флаг, значение) в
буфер вызывающего. **Ни NAND, ни flash, ни файловых операций, ни смены режима** — vendor-PTP поверхность
исчерпывается чтением/записью свойств. Стандартные `0x9801/0x9802/0x9803/0x9805` рекламируются в DeviceInfo
как MTP-расширения.

## 6. Ответ на вопрос (e): что доступно без тача

`[Статически]`

1. **Стандартные control-запросы** (всегда): GET_DESCRIPTOR (device/config/string/qualifier/other-speed),
   SET_INTERFACE, GET/SET/CLEAR_FEATURE, GET/SET_CONFIGURATION, GET_STATUS, SET_ADDRESS — диспетчер
   `0x2ec2f8`, callback дескрипторов `0x2ff020`.
2. **Идентичность:** `2dbd/0001` (YI-M1) при mode 0/1/3; **`2dbd/012e` (ASDK00) при любом mode>4**
   (PID-getter `0xb4d1c`) — согласуется с наблюдённым «кабель при включении → ASDK00».
3. **Mass Storage (mode 4):** class-запросы `0xfe/0xff`; SCSI/BOT, включая **vendor-CDB `0xF8`**
   (субкоманда `CDB[3]`) — единственный vendor-SCSI канал; это кандидат на «сервис/диагностику», но
   семантика субкоманд в `0x310xxx` до конца не прослежена.
4. **PTP (mode 5):** class-запросы 0x64–0x67; PTP-операции с vendor-опкодами (только свойства).
5. **UVC (mode 9):** class-запросы 0x81–0x87 + request 1, camera/stream-хелперы.
6. **Чего нет:** vendor-control запросов с эффектом (только `0xB0` no-op), DFU/flash/RAM-write control-запросов,
   скрытых debug-интерфейсов в статических дескрипторах.

## 7. Открыто

1. Семантика субкоманд vendor-CDB `0xF8` в `0x310xxx` (может ли достигать записи/стирания/flash — не показано).
2. Что такое mode 0x11 и mode 8 в терминах USB-device (набор интерфейсов); не является ли mode 0x11
   «USB IN»-режимом из строки `"USB IN"` (rodata `0x54c309`).
3. Runtime-поведение generic-команд `0x2ff020` (7 read-команд) — прямой callsite не найден, вызов только через
   зарегистрированные слоты.
4. Может ли runtime-сборка `0x1098c0` добавлять иные интерфейсы (в статике — нет).

## 8. Критика собственного вывода

1. `[Статически]` Маршрутизация «standard/class/vendor» выведена из state-byte `0xc14615c8` (биты 5–6), а не
   из живого `bmRequestType`; однако таблица bRequest совпала с USB 2.0 Table 9-4 полностью (0,1,3,5,6,8,9,10,11),
   что делает отождествление очень сильным, но косвенным.
2. `[Статически]` Вывод «vendor `0xB0` — no-op» опирается на `0x2ec3e8 = bx lr`; если этот адрес в runtime
   подменяется/патчится, поведение изменится — статически это не проверяемо.
3. `[ГИПОТЕЗА]` Отсутствие side effects у PTP-vendor-опкодов доказано для самих хендлеров; транзитивные
   эффекты вызываемых ими структурных записей не отслеживались (вызовов нет, но запись в общий буфер может
   влиять на парсер выше).
4. `[Статически]` Полный обход всех SCSI-команд `0x310xxx` не сделан; «нет vendor-CDB кроме 0xF8» верно для
   фильтра `0x30be54`, но не исключает, что стандартные CDB обрабатываются кодом с побочными эффектами.
5. `[Проверено на камере: нет]` Ни один запрос не исполнялся на устройстве; выводы — о коде.

## 9. Evidence

* [evidence/rea-usb-service-second-pass.json](../evidence/rea-usb-service-second-pass.json) — маршрутизация
  standard/class/vendor, таблица bRequest, callback дескрипторов, vendor `0xB0`, SCSI `0xF8`, UVC/MS
  дескрипторы, setter'ы режимов, аудит PTP-хендлеров, вердикт и границы.
* [evidence/rea-usb-service-first-pass.json](../evidence/rea-usb-service-first-pass.json) — проход 1.
