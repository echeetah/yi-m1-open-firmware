# REA: BLE-обход — свойства/разрешения GATT-таблицы и security-слой ATT (проход 1)

Дата: 2026-10-24, Europe/Belgrade. Роль: teammate `gatt-trace-auditor`, team task `task-13` (ветка BLE-обхода: `...da0 → ...da4 → read ...da6 → write ...da5` без SMP/бондинга).
Входы — только чтение: `derived/trusted/{text,rodata,data}.decompressed`, SHA-256 сверены скриптом
([`rea-blesec-audit.py`](../evidence/rea-blesec-audit.py): `text d4473ea2…df65`, `rodata 128e19ea…7fea`, `data 0938ef22…71a4`).
Evidence: [`rea-blesec-pass1.json`](../evidence/rea-blesec-pass1.json). Метод — [`REA_TOOLCHAIN_AND_METHOD_RU.md`](REA_TOOLCHAIN_AND_METHOD_RU.md):
`arm-none-eabi-objdump -D` по `/tmp/m1elf/text.elf` (второй декодер) + Capstone 5.0.7 (detail, CFG) + `struct.unpack`.
Камера недоступна: **всё `[Статически]`, `[Проверено на камере: нет]`**; ничего не патчилось и не исполнялось.

Опора на прошлые проходы (не дублирую): [158](DIALOG_1D00_BLE_ATT_WRITE_GATE_HUNDRED_FIFTY_EIGHTH_PASS_RU.md),
[159](DIALOG_1D00_BLE_SERVICE_FLAG_SOURCE_HUNDRED_FIFTY_NINTH_PASS_RU.md), [160](DIALOG_1D00_BLE_CONNECTION_MODE_SOURCE_HUNDRED_SIXTIETH_PASS_RU.md),
[161](DIALOG_1D00_BLE_ATT_EVENT_POINTER_HUNDRED_SIXTY_FIRST_PASS_RU.md), а также [проход 2 task-4](REA_GATT_DA0_TRACE_SECOND_PASS_RU.md).

---

## 1. (a) GATT-таблица `c09c3828`: properties, permissions, security

`[Статически]` Таблица — 12 записей × 0x1c: `[0..0xF]` UUID (обратный порядок байт), `+0x10` длина UUID (везде `0x10`),
`+0x14` props, `+0x18` максимальная длина значения. **Других полей (в т.ч. security/encryption) в записи нет** — это
следует из раскладки, которую читает runtime-билдер (`0x27a84–0x27ac4`, см. проход 2 task-4 §6).

| idx | UUID (…-25ad-477b-a884-5038b6de4649) | props | permission (билдер) | max_len | CCCD |
|---|---|---|---|---|---|
| 0 | `41106da0` `PAIRING_INIT` | `0x08` write | **1** (write) | `0x14` | нет |
| 1 | `41106da2` `FIRMWARE_INFO` | `0x02` read | **2** (read) | `0x1f` | нет |
| 2 | `41106da3` | `0x02` read | **2** (read) | `0x1f` | нет |
| 3 | `41106da4` `START_SESSION` | `0x08` write | **1** (write) | `0x14` | нет |
| 4 | `41106da5` `WIFI_SWITCH` | `0x08` write | **1** (write) | `0x14` | нет |
| 5 | `41106da6` `WIFI_AP_KEYSHARE` | `0x02` read | **2** (read) | `0x1f` | нет |
| 6 | `41106da7` `PAIRING_NOTIF` | `0x10` notify | 0 (value) | `0x1f` | **да** (perm 3) |
| 7 | `41106dad` `RESUME_RELATED` | `0x08` write | **1** (write) | `0x14` | нет |
| 8 | `41106da9` `PAIRING_FORGET` | `0x08` write | **1** (write) | `0x14` | нет |
| 9 | `41106dae` | `0x10` notify | 0 (value) | `0x1f` | **да** (perm 3) |
| 10 | `41106dac` `SYNC_TIME` | `0x08` write | **1** (write) | `0x14` | нет |
| 11 | `41106daf` | `0x10` notify | 0 (value) | `0x1f` | **да** (perm 3) |

`[Статически]` Как props превращается в permission-слово ATT-атрибута (`0x1f26f4–0x1f2730`):

```
0x1f26f4 ldrb r0,[r4,#17]      ; props
0x1f26f8 mov fp,#0
0x1f26fc tst r0,#2 ; movne fp,#2      ; read (bit1)
0x1f2704 tst r0,#8 ; orrne fp,fp,#1   ; write (bit0)
0x1f2730 strh fp,[sp,#20]             ; permission -> структура атрибута
0x1d9e8c ... 0x1d9f48 ldrh r2,[r4,#12]; 0x1d9f50 strh r2,[r5]  ; [attribute+0] = permission
0x1d9f40 strb r0,[r5,#3]              ; [attribute+3] = selector (8 = value, 9 = CCCD)
0x1d9f58 mov r0,#8; strh r0,[r5,#4]   ; flags по умолчанию 8
             (+ возможные OR 0x0c/0x02/0x10 из [struct+0]/[+4]/[+8] — локально нулевые)
```

Байты (проверено `struct.unpack`): `0x1f26f4 = 11 00 d4 e5` (`ldrb r0,[r4,#17]`), `0x1f26f8 = 00 b0 a0 e3`
(`mov fp,#0`), `0x1f26fc = 02 00 10 e3` (`tst r0,#2`), `0x1f2704 = 08 00 10 e3` (`tst r0,#8`),
`0x1f2730 = b4 b1 cd e1` (`strh fp,[sp,#20]`); `0x1d9f48 = bc 20 d4 e1` (`ldrh r2,[r4,#12]`),
`0x1d9f50 = b0 20 c5 e1` (`strh r2,[r5]`), `0x1d9f40 = 03 00 c5 e5` (`strb r0,[r5,#3]`),
`0x1d9f58 = b4 00 c5 e1` (`strh r0,[r5,#4]`).
Для notify-характеристик (`props & 0x30`) дополнительно создаётся CCCD: `0x1f27a8 = 29 0c 80 e2`
(`add r0,r0,#0x2900` — UUID `0x2902`), `0x1f2854–0x1f2858` (`mov r0,#3` + `strh`) → permission `3`,
`0x1f285c–0x1f2860` (`mov r0,#9` + `strb`) → selector `9`.

`[Статически]` **Итог (a):** у всех 12 характеристик ATT-permission принимает только значения `1` (write), `2` (read) или `3` (CCCD read+write);
поля security/encryption/authentication (биты `0x04/0x10/0x40/0x100` permission-слова) билдером **не выставляются** — в таблице нет источника для них.
`[Статически]` Это не «нет проверок вообще»: проверки есть на уровне ATT precheck (ниже), но они сравнивают
только read/write-биты, пока не активен глобальный LESEC-конфиг (§2).

## 2. (b-1) ATT precheck: где именно проверяются permission и security

`[Статически]` Два precheck'а, вызываемые из обработчиков ATT (не из `0x150064`):

* **write**: `0x1dcc9c` (вызовы `0x1dd0e8`, `0x1dd6d0`), биты: `0x1dccd4 = b0 00 d7 e1` (`ldrh r0,[r7]`),
  `0x1dccd8 = 01 00 10 e3` (`tst r0,#1`), далее `03 00 a0 03` (`moveq r0,#3`) — нет bit0 → `status=3`, отказ.
* **read**: `0x1dc9cc` (вызовы `0x1da250`, `0x1db4d0`, `0x1db824`, `0x1db9c0`), `0x1dca58 = 02 00 10 03`
  (`tst r0,#2`), далее `02 00 a0 03` (`moveq r0,#2`) — нет bit1 → `status=2`, отказ.

`[Статически]` Дополнительные security-биты (нашлись в тех же функциях):
`bit2 (0x04)` = authorization (ветка `0x1dcd44`/`0x1dca6c` → L2CAP/LESEC authorize);
`bit4 (0x10)` = authentication (проверка `[conn+0xf1]`);
`bit6 (0x40)` = отдельный security-режим (`0x1dce00`);
`bit8 (0x100)` = encryption (проверка `[conn+0xee]==2`, `0x1dcdd0`/`0x1dcb40`).
Ни один из них у наших 12 записей не выставлен.

`[Статически]` Ключевой фильтр безопасности — **глобальный LESEC-конфиг**:

```
0x1dccf0/0x1dccf4 (write) и 0x1dca70/0x1dca74 (read):
   ldrb r0,[conn+0xc]; cmp r0,#2; bne <skip>     ; LESEC-блок только для LE-линка
0x1dccf8 / 0x1dca78: bl 0x1e8210
   cmp r0,#0; beq <skip>                          ; [c145021c+0x76c]==0 -> security-блок НЕ выполняется
```

Т.е. при нулевом `[c145021c+0x76c]` write/read проходят при одном лишь permission-бите. Значение `[c145021c+0x76a]`
(LESEC mode) читается только если блок активен (`0x1e81f4`).

## 3. Service-флаги `[service+0x12]` — это тип линка, а не шифрование

`[Статически]` Создание сервиса: `0x1de588` обнуляет `[service+0x12]`, затем при arg==1 пишет `4`, при arg==2 — `8`
(`0x1de58c–a0`); активация (`0x1d9858–60`) делает `|= 2` (итог `6` для LE-сервиса нашего UUID). Перед ATT-обработчиком
(`0x1dcf60`, сервис берётся через `0x1dd610`) выполняется:

```
0x1dcfb4 = 12 20 d1 e5  ldrb r2,[r1,#0x12]
0x1dcfb8 = 04 00 12 e3  tst  r2,#4 ; ldrbne r3,[r6,#0xc]; cmpne r3,#2 ; иначе status=0x80
0x1dcfc8 = 08 00 12 e3  tst  r2,#8 ; ldrbne r2,[r6,#0xc]; cmpne r2,#1
```

`[Статически]` `[conn+0xc]` — **тип RemDev**, а не состояние шифрования: в `.text` сохранена assert-строка
`RemDev-type == BR_EDR_LINK` (`0x1dac98`, дубль `0x1ed0f0`), а LE-объект создаётся инициализатором `0x1e3154`
(обнуление `0x24c` байт, `[obj+0xc]=2`, return 0x1e3204). Значения: `1`=BR/EDR, `2`=LE.
Поэтому наш фильтр `bit4 → [conn+0xc]==2` означает «LE-линк», а не «зашифрован». Encryption-состояние — это
`[conn+0xee]` (`encryptState`: `BES/NOT_ENCRYPTED`/`BES_ENCRYPTED`, assert-строки `0x1cc244`/`0x1e19d4`) и
`[conn+0xf1]` (auth). Они проверяются только в security-блоках при выставленных permission-битах/конфиге.

## 4. Сопоставление с операциями обхода

`[Статически]`

| операция | UUID/idx | permission | write-precheck `0x1dcc9c` | read-precheck `0x1dc9cc` | security-блок |
|---|---|---|---|---|---|
| write `...da0` | 0 | 1 (bit0) | проходит (bit0 есть) | — | только если `[c145021c+0x76c]!=0` |
| write `...da4` | 3 | 1 | проходит | — | то же |
| write `...da5` | 4 | 1 | проходит | — | то же |
| read `...da6` | 5 | 2 (bit1) | — | проходит (bit1 есть) | то же |
| read `...da2/...da3` | 1,2 | 2 | — | проходит | то же |

`[Статически]` Никаких проверок link-key/encryption/authenticated **в самих ATT-обработчиках** `0x1dcc9c/0x1dc9cc`
для этих записей нет — только permission-биты и (потенциально) глобальный конфиг. Что именно в конфиге — проход 2.

## 5. Итог прохода 1

1. `[Статически]` Все 12 записей: security-флагов нет, permission = read/write (+ CCCD read+write для notify-характеристик).
2. `[Статически]` ATT precheck write требует только bit0, read — bit1; security-ветки (auth/encrypt/authorize) не активны
   для этих атрибутов.
3. `[Статически]` Единственный дополнительный фильтр — глобальный LESEC-конфиг (`[c145021c+0x76c]`); его значение и
   инициализация — проход 2.
4. `[Статически]` Service-flag `4` требует LE-линк (`[conn+0xc]==2`), а не шифрование.
5. `[Проверено на камере: нет]` живые значения конфига/handle/сервис-флагов не снимались.

## 6. Критика собственного вывода

1. Раскладка ATT-атрибута (`[attribute+0]=permission`, `[+3]=selector`, `[+4]=flags`) восстановлена по коду
   `0x1d9e8c/0x1d9f40–58`; это реконструкция по инструкциям, не символы SDK.
2. Семантика permission-битов `0x10/0x40/0x100` — вывод из проверок в `0x1dcc9c/0x1dc9cc`; для наших записей они
   не используются, поэтому ошибка в их трактовке не влияет на вывод.
3. `[conn+0xc]` как RemDev-type — по assert-строке и инициализатору; других писателей не переписывал.
4. Ограничение: сборка/регистрация атрибутов может выполняться не для всех 12 записей одновременно (guard'ы
   `0x27adc`/`0x280b4` — прошлые проходы); это не меняет permission-модель, но влияет на «живую» таблицу.
5. `[Проверено на камере: нет]` — ничего не исполнялось; образ не менялся.
