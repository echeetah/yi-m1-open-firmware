# REA: BLE-обход — SMP/security-конфиг, LESEC-гейт и вывод о работе без бондинга (проход 2)

Дата: 2026-10-24, Europe/Belgrade. Роль: teammate `gatt-trace-auditor`, team task `task-13`, второй проход.
Продолжение [прохода 1](REA_BYPASS_BLE_SEC_FIRST_PASS_RU.md) (permissions/security 12 записей, ATT precheck, service-флаги).
Входы — только чтение, SHA-256 сверены аудитором [`rea-blesec-audit.py`](../evidence/rea-blesec-audit.py);
evidence — [`rea-blesec-pass1.json`](../evidence/rea-blesec-pass1.json), [`rea-blesec-pass2.json`](../evidence/rea-blesec-pass2.json).
Камера недоступна: **всё `[Статически]`, `[Проверено на камере: нет]`**.

---

## 1. Что вообще есть в прошивке (карта security-стека)

`[Статически]` В `.text` сохранены assert-строки и пути исходников, по ним однозначно идентифицируются модули:

| модуль | якорь | строки/факты |
|---|---|---|
| SMP | `0x1e91e0` — `…/le/stack/le/smp.c` | `SMP_STATE_STK_GENERATION` (`0x1e159c`), `SmpStoreToDeviceRecord(&rec,(ctx->bonding?1:0),0)` (`0x1e198c`), `SMP_IO_KEYBOARD_DISPLAY`, `SMP_KEYOP_*` |
| LESEC/SEC | `0x1e81f4/0x1e8210`, `0x1e883c`, `0x1e8f10…` | `LESEC_RESULT_OK_NO_SECURITY` (`0x1ef590`), `secResult > LESEC_RESULT_OK_NO_SECURITY`; `RemDev->encryptState`, `authState` |
| GATT security | `0x1ec79c` — `…/le/stack/le/gattsecurity.c` | `GATTSEC_SECURITY_COMPLETE/SECURITY_REQUEST/AUTHORIZATION_REQ` (`0x1ed19c`) |
| app bonding | `0x1f7820` — `…/minios/me_app/aic_bond.c` | `bond_timer > 0` (`0x1f7890`), state machine `0x1efd40` |
| классический SEC | `0x1cbd60`, `0x1ccd50` | `secSimplePairMode == BSP_SIMPLE_PAIRING_ENABLED`, `BSM_SEC_MODE_3/2` (BR/EDR) |

`[Статически]` То есть в прошивке **полноценный** SMP (pairing/bonding, LTK/STK-распределение, device record)
и GATT security с запросами security/authorization. Вопрос не «есть ли SMP», а «требуется ли он для наших операций».

## 2. Инициализация LESEC: mode и параметры

`[Статически]` LESEC-конфиг живёт в двух глобалах:
* `c145021c` — LE/ATT-конфиг: `+0x76a` (byte, LESEC mode), `+0x76c` (word, «security required»), `+0xc9c` (GATTSEC token);
* `c145421c` — внутренний LESEC-контекст: `+0x5bc/0x5bd/0x5be/0x5bf` (параметры, задаются `0x1e8f10/0x1e8fb4/0x1e8f3c/0x1e8f84/0x1e8fdc`).

`[Статически]` Инициализация в BLE-стеке (pass 154: `0x19f2f0/0x19f340` — init-цепочка):
`0x19f340` вызывает `0x1e6f94` (регистрация SMP/LESEC-токена) и `0x19f3a0` → `0x1a0d44` — установка LESEC-параметров:

```
0x1a0d44 (вызывается из 0x19f3a0)
  0x1a0d60 mov r6,#3 ; [app_state]=3
  0x1a0d70 0x1e8f10(3)     ; [c145421c+0x5bc]=3
  0x1a0d80 0x1e8fb4(0)     ; параметр
  0x1a0d8c 0x1e8f3c(0)     ; параметр
  0x1a0d98 0x1e8f84(0)     ; параметр (key size; валидный диапазон 7..16)
  0x1a0da8 0x1e8fdc(0,0)   ; пара параметров
  0x1a0b70(3); 0x1a0c00(4); 0x1a0c4c(16); 0x1a0c98(0,0)
  0x1a0df0 0x1a0cf8(0)     ; -> при отличии от кэша: 0x1e81c8(0) -> [c145021c+0x76a]=0
```

`[Статически]` `0x1e81c8` — setter режима: `if (arg>4) return 1; [c145021c+0x76a]=arg; return 0`.
`0x1a0cf8` сравнивает с кэшем (`[0x1a0e78]`, BSS=0) и при равенстве не вызывает setter — в обоих случаях **LESEC mode = 0**
после инициализации. Смысл 0 — «безопасность не запрашивается» (`LESEC_RESULT_OK_NO_SECURITY` в assert-строке
показывает, что такой результат предусмотрен API).

## 3. Ключевой гейт ATT: `[c145021c+0x76c]`

`[Статически]` Getter `0x1e8210`: `return *(u32*)(c145021c+0x76c)` (`0x1e827c` literal = `c145021c`, `0x1e821c ldr r4,[r0,#0x76c]`).
В ATT precheck (`0x1dccf8`/`0x1dca78`) `cmp r0,#0; beq skip` — **если слово 0, LESEC-блок не выполняется вообще**,
и остаётся только permission-проверка (§1 прохода 1).

`[Статически]` `c145021c` — BSS: образ `.data` заканчивается на `0xc0a02e50` (vma `0xc09b0000` + `0x52e50`), а `c145021c` много выше;
значит начальное `[+0x76c] = 0`. Писатели:
* перепись exact-literal'ов базы `c145021c`: 4 aligned слова в `.text` (`0x1e2770/0x1e6174/0x1e8744/0x1e8a14` + др.),
  CFG-taint от всех 10 PC-relative загрузок базы — **ни одного store в `+0x76c`**;
* единственный `store` с `disp=0x76c` в `.text` — `0x1feec4: strb r3,[r1,#0x76c]`, но там другая база:
  `r1 = [0x1ff164]=c144f21c + [0x1ff1fc]=0x2ca0` → `c144f21c+0x2ca0+0x76c = c1452628`, **не** `c1450988`.
  Это командный диспетчер (`0x1fedd0`, opcode base `0x802`, нет прямых BL-callers — вызов через таблицу), а не init.

`[Статически]` **Вывод:** по статике в конфигурации «как прошито» `[c145021c+0x76c] == 0` ⇒ ATT write/read для наших 12 записей
проходят без LESEC-проверок encryption/authentication; остается лишь `permission` (bit0 write / bit1 read).

`[Статически]` Если бы слово было ненулевым (гипотетически), сработал бы `0x1e883c` (LESEC access check):
при `[conn+0xee]` (encryptState) `==0 → 1`, `==1 → 2`, и precheck трактует `1/2` как отказ `0x0f`; `0/3` — продолжение.
То есть при включённом конфиге незашифрованный линк действительно получал бы отказ — но этот режим в текущем образе
не включается ни одним найденным путём (границы §8).

## 4. Подключение и pairing: есть ли автоматический запрос security

`[Статически]` Создание LE-соединения `0x1e57f8`: `0x1e3154` создаёт RemDev (обнуление `0x24c` байт, `[obj+0xc]=2`,
`0x1e31a0–a8`), затем `0x1e5820–0x1e5874` копирует поля события (`+0x30`, `+0x24`, `+0x20`, адрес `+0x18`, `+0xe6/0xe8/0xea`, `+0xec`)
и `0x1e5cf4` вставляет RemDev в список. **Вызовов SMP/security-request в этом пути нет.**
`encryptState` (`[conn+0xee]`) и `authState` (`[conn+0xf1]`) остаются в начальных значениях (структура обнулена).

`[Статически]` GATT security (`gattsecurity.c`) запускается из ATT только в security-ветках precheck'ов (биты `0x04/0x10/0x40/0x100`
или активный `+0x76c`), которых у наших атрибутов нет. App-bond (`aic_bond.c`, state machine `0x1efd40`) вызывается
из `0x1d3320` (событийный путь GATTSEC) и регистрирует свой токен `[c145021c+0xc9c]` через `0x1fbef4` — то есть
готов обработать security-событие, но сам события не инициирует.

`[Статически]` SMP умеет Just Works: `ioCap` валидируется 0..3 (`0x1a068c`), `SMP_IO_KEYBOARD_DISPLAY` — верхняя граница
(`0x1eaf7c`); bonding-флаг выставляется в `SmpStoreToDeviceRecord`. При этом ничто не мешает и не требует pairing для
наших операций: **статического пути «на connect/на ATT-доступ запросить SMP» без security-битов/конфига не найдено.**

`[Проверено на камере: нет]` живые `[c145021c+0x76a/+0x76c]`, service flags, `[conn+0xc]`, encryptState не снимались.

## 5. (c) Проверки в обработчиках выше ATT

`[Статически]` Диспетчер `0x150064` (и подписка/CCCD-ветка `0x1507b0`) работают с уже доставленным GATT-событием:
`event[0]` (`0x10020/0x10021/0x200102`), `event[1]` → запись с UUID `r5+8`, subtype, `r6` = индекс записи.
В окнах `0x150064–0x150120` и `0x1507b0–0x1507d0` **нет обращений к RemDev/link-key/encryptState/authState** —
никаких собственных security-проверок у `...da0/...da4/...da5/...da6` на этом уровне нет; всё, что могло бы отфильтровать
запрос, находится ниже (ATT precheck `0x1dcc9c/0x1dc9cc` + `0x1dcf60`), и при конфиге по умолчанию пропускает.
Проверки состояния *протокола* (ключ/сессия) внутри case'ов `...da4`/`...da6` — отдельный прикладной слой; в этом
проходе он не разбирался (это предмет других проходов), т.е. вывод ниже ограничен BLE/GATT-уровнем.

## 6. (d) Практический сценарий без SMP-бондинга

`[Статически]` Для последовательности `LE connect → write ...da0 → write ...da4 → read ...da6 → write ...da5`:

| шаг | ATT-гейт | security-гейт |
|---|---|---|
| `...da0` write (perm 1) | `0x1dccd8 tst #1` ✓ | service flag 4 → `[conn+0xc]==2` (LE) ✓; LESEC-блок выключен (`+0x76c=0`) |
| `...da4` write (perm 1) | ✓ | то же |
| `...da5` write (perm 1) | ✓ | то же |
| `...da6` read (perm 2) | `0x1dca58 tst #2` ✓ | то же |
| `...da2/...da3` read (perm 2) | ✓ | то же |
| CCCD `...da7/...dae/...daf` (perm 3) | read+write ✓ | то же |

`[Статически]` **Вывод (d):** на уровне BLE/GATT сценарий без SMP-бондинга/шифрования **статически допустим**:
стек не требует encryption для этих характеристик в прошитой конфигурации; ATT-ответы должны быть `0x00` (Success),
а не `0x05`/`0x0f` (Insufficient Authentication/Encryption). SMP при этом доступен, но не обязателен; Just Works
проходил бы без ввода на камере, однако именно для обхода его можно не запускать.
`[ГИПОТЕЗА/данные проекта]` Камера сама ожидает write `...da0` **до** пары (клиент `ble_keyhack.py`: `start_notify(...a7)` →
`write_gatt_char(...a0)`; в живой сессии появляется диалог `0x1d00`) — это косвенно подтверждает, что ATT-запись `...da0`
на голом LE-соединении разрешена; статически это согласуется с §1–§4.
`[Остаточный риск]` Прикладные обработчики могут проверять состояние пары/сессии внутри case'ов; это не опровергнуто
(сценарий обхода целиком — предмет следующего прохода с трассировкой `...da4`/`...da6`).

## 7. (e) Что статически доказано / что требует камеры, безопасный тест-план

`[Статически]` Доказано (в границах просмотренных путей):
1. Все 12 записей: `permission` = write(1)/read(2)/CCCD(3); security-битов `0x04/0x10/0x40/0x100` нет.
2. ATT write-precheck проверяет bit0, read-precheck — bit1; security-ветки не активируются для этих записей.
3. LESEC-блок precheck'ов включается только при `[c145021c+0x76c]!=0`; слово в BSS, начальное 0; писателей (литеральный
   census + CFG-taint) не найдено; найденный «похожий» `0x1feec4` пишет в другой структуре (`c1452628`).
4. LESEC mode при инициализации стека = 0 (`0x1a0d44` ← `0x19f3a0` → `0x1a0cf8(0)`).
5. `[service+0x12]=6`: bit4 требует `[conn+0xc]==2` — это тип RemDev (LE), не шифрование (assert `RemDev-type == BR_EDR_LINK`).
6. На connect нет вызовов SMP/security request (`0x1e57f8`, `0x1e5cf4`); GATTSEC/app-bond запускаются только событиями
   security, которых без выставленных битов/конфига нет.

`[Требует камеры]` живые `[c145021c+0x76a/+0x76c]`, `[service+0x12]`, `[conn+0xc]`, `encryptState`, фактические ATT-ответы,
наличие SMP Pairing Request после connect/write, прикладные проверки состояния в `...da4/...da6`.

`[Тест-план, НЕ выполнялся]`
1. HCI-snoop (btsnoop/sysdiagnose) на телефоне, включён на всё время теста.
2. `bleak` connect без предварительного pairing/bonding; зафиксировать, посылает ли камера SMP Pairing/Security Request.
3. Service discovery; `read ...da2/...da3` — ATT-ответы (ожидаемо Success).
4. `write ...da0` c `response=True` — ожидаем Write Response; в GUI камеры появляется `0x1d00`.
5. Диалог не подтверждать; `write ...da4` (`START_SESSION`) — зафиксировать ATT-ответ и notify `...da7`.
6. `read ...da6` (Wi-Fi creds) и `write ...da5 "ON"` — с логом ATT-ответов; сверить с HCI (нет ли SMP/encrypt между шагами).
7. Все наблюдения — только чтение логов; прошивку не менять, SMP не форсировать; тест — с разрешения владельца на
   отдельном тестовом канале (возможен сброс/пере-паринг камеры).

## 8. Критика собственного вывода

1. Отрицательный результат «`+0x76c` никогда не пишется» ограничен: exact-literal census базы `c145021c`, CFG-taint от
   10 PC-relative загрузок, линейный/CFG-анализ. `memcpy`/структурные копии, указатели из RAM, DMA/IRQ, Thumb,
   вычисляемые базы — не исключены. Это **не** теорема об отсутствии записи.
2. Семантика `+0x76c` как «security required» восстановлена из использования в precheck; имя поля в SDK неизвестно.
3. Семантика `[conn+0xc]` как RemDev-type — из assert-строки `RemDev-type == BR_EDR_LINK` и инициализатора `0x1e3154`;
   живые значения не измерялись.
4. «На connect нет auto-pairing» — ограниченный negative: просмотрены `0x1e57f8/0x1e5cf4`; app-bond state machine
   (`0x1efd40`) и его триггеры не переписаны полностью.
5. Сценарий обхода проверен только на уровне BLE/GATT: прикладные проверки состояния (session/ключ) в обработчиках
   `...da4`/`...da6` не анализировались — это отдельный слой, и его результат может изменить вывод end-to-end.
6. `[Проверено на камере: нет]` — ни один runtime-факт не подтверждён; на камере ничего не запускалось.

## 9. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-blesec-audit.py     # exit 0, пишет pass1/pass2 evidence
arm-none-eabi-objdump -D --start-address=0x1dcc9c --stop-address=0x1dcdf0 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1dc9cc --stop-address=0x1dcb20 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1dcf60 --stop-address=0x1dd060 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1f26f4 --stop-address=0x1f2760 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1a0d44 --stop-address=0x1a0e04 /tmp/m1elf/text.elf
```
