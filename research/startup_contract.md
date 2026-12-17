# Startup contract по уточнённой sequential-модели `.text`

Дата: 2026-10-17. Статусы: **observed** — байты и исходная несжатая `.secinfo`; **modeled** — интерпретация sequential decoder и CP15-compatible архитектуры; **hardware unknown** — реальные значения аппаратных регистров и выполнение на камере. Ничего на камере не запускалось.

## Воспроизводимый вход

```sh
python3 open-firmware/tools/trace_startup.py
```

Скрипт не выполняет ARM-код. Он проверяет SHA исходников, длину `.text` по raw `.secinfo`, сопоставляет шесть stack tops с section records, извлекает PC-relative literals, CP15 instructions и различия старого dump с моделью. Выходы: `open-firmware/evidence/startup/contract.json`, `annotated_disassembly.txt`.

| Артефакт | Размер | SHA-256 |
|---|---:|---|
| `open-firmware/derived/factory-sequential/text.decompressed` | 4 445 304 | `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65` |
| Прежний `agent-tasks/work/unpack_original/firmware.bin.0.00008192.decompressed` | 4 445 305 | `b1502556805e122dd2de12657ff6c272f0e61d52c214946ee1c883de18693516` |
| Исходная несжатая секция0 | 7 370 752 | `2648b84f575cfc8a9669d35182e5f0e822f64d017d1ff0e22533adf1d74b2692` |

Authority длины и адреса: linked `.secinfo` record `.text`, offset секции0 `0x10f4`, address `0x2000`, length `0x43d478`. File offset в `.text` равен `VMA−0x2000`. Source compressed bytes имеют SHA `551ec898cb02440761f35ad53d808699577471f75ccdc9b408ddb6fac2324067`, находятся в едином update container по offset8448 и имеют длину3117328. Полная derivation provenance сохранена root в `open-firmware/derived/factory-sequential/provenance.json`.

**Ограничение:** sequential decoder выдаёт существенно более согласованный код и таблицы, но аппаратный RAM output не получен. Поэтому «уточнённая модель» точнее, чем «аппаратно подтверждённая прошивка».

## 1. Reset chain и banked stacks

Содержимое reset handler `0x2000–0x2088` практически не зависит от спорных перекрывающихся ссылок: сами активные инструкции этого участка совпадают с прежним dump. Изменены последующие NOPs/loops.

Последовательность:

1. `0x2000–0x202c`: устанавливает режимы и SP.
2. `0x2030: bl 0x24c8`: динамическая настройка и заполнение TCM.
3. `0x2034: bl 0x2420`: конечные protection regions/cache attributes.
4. `0x2038–0x2068`: проверяет первые32 байта `.bss`.
5. При ненулевом результате `0x206c: bl 0x20a0` очищает весь `.bss`.
6. `0x2070–0x2084`: записывает две границы runtime memory pool в globals.
7. `0x2088: b 0x5304`: передаёт управление kernel entry.

| Mode | CPSR control immediate | SP literal | Raw `.secinfo` stack range | Проверка |
|---|---:|---:|---|---|
| FIQ | `0xd1` | `0xc18140a0` | `.stack_fiq [0xc18130a0,0xc18140a0)` | SP=end |
| IRQ | `0xd2` | `0xc18150a0` | `.stack_irq [0xc18140a0,0xc18150a0)` | SP=end |
| SVC | `0xd3` | `0xc18160a0` | `.stack_svc [0xc18150a0,0xc18160a0)` | SP=end |
| ABT | `0xd7` | `0xc18170a0` | `.stack_abt [0xc18160a0,0xc18170a0)` | SP=end |
| UND | `0xdb` | `0xc18180a0` | `.stack_und [0xc18170a0,0xc18180a0)` | SP=end |
| SYS | `0xdf` | `0xc18190a0` | `.stack_sys [0xc18180a0,0xc18190a0)` | SP=end |

Каждый stack имеет размер0x1000; literals находятся в `.text VMA0x2134..0x2148`. После последнего переключения startup работает в SYS mode с IRQ/FIQ mask bits. USR mode отдельно не задаётся. `.stack_usr` существует в `.secinfo`, но её нельзя выдавать за отдельный SP assignment в этом handler.

Все адреса SP — **верхние границы соответствующих секций**, а не начала, хотя они одновременно совпадают с началами следующих section records. Это снимает неоднозначность старых memory-map interpretations.

## 2. `.bss`: ограниченная проба и полный clear

Literals:

- `VMA0x214c = 0xc1400000` — `.bss` start;
- `VMA0x2150 = 0xc15bc1fc` — end exclusive;
- длина = `0x1bc1fc` =1 819 132 байта; совпадает с исходной `.secinfo`.

`0x2044` делает `ldm r2!,{r4,r5,r6,r7,r8,r9,r12,lr}` и OR всех восьми words. Если OR=0, переходит на `0x2070`, **не проверив остальную `.bss`**. Если OR!=0, вызывает clear `[start,end)`.

Следовательно, правильная формулировка — «skip clear, если первые32 байта равны нулю». Формулировки «проверяет всю BSS», «доказывает, что IPL уже очистил всю память» или «startup всегда очищает BSS» не соответствуют коду. Вероятное назначение — избежать повторной очистки после IPL, но полнота предшествующей очистки не устанавливается этим probe.

Функция `0x20a0–0x2130`:

- обнуляет восемь source registers;
- очищает по256 байт восемью `stm ...!`;
- затем по32 байта;
- затем по4 байта;
- затем по одному байту.

Это обычный full-span clear с обработкой хвоста, не только один32-байтный store. Дизассемблирование corrected-модели восстанавливает все восемь последовательных stores. Function принимает r0=start, r1=end, вычисляет r2=end−start; её собственный frame находится на уже настроенном SYS stack.

Для собственного открытого startup допустим более консервативный всегда-выполняемый clear своей BSS; повторение vendor first32B heuristic не является требованием совместимости без восстановления полного IPL state.

## 3. Две runtime границы и kernel entry

Перед kernel branch:

```text
*(uint32_t *)0xc15cb6dc = 0xc16d7ba0
*(uint32_t *)0xc15cb6e0 = 0xc18120a0
```

Сопоставление с `.secinfo`:

- `0xc16d7ba0` — `.rtosmem` start и одновременно `.heap` end;
- `0xc18120a0` — `.rtosmem` end и `.stack`/`.stack_usr` start;
- длина `.rtosmem` — `0x13a500` =1 287 424 байта;
- destination globals находятся внутри `.noinit`, а не очищаемой `.bss`.

Это устанавливает числовые границы и placement globals. Название «allocator pool» — обоснованная интерпретация, но точный allocator ABI и runtime ownership ещё не восстановлены.

Kernel entry `0x5304`:

```arm
0x5304: str lr, [sp, #-4]!
0x5308: bl 0x5320
0x530c: ldr r0, [pc, #8] ; literal0x531c = 0x0043f914
0x5310: bl 0x00198980
0x5314: mov r0, #0
0x5318: pop {pc}
```

`0x5320` вызывает `0x232c`, затем `0x4594`; отрицательный status может вызвать бесконечный loop `0x53ac`. Подробные аппаратные действия этих callees находятся вне этой узкой работы.

В modeled `.rodata` по `0x43f914` words: `[0,1,0x52f0,0x1e,0x400]`, затем ASCII `inittsk`. Функция `0x52f0` вызывает `0x5340`, затем `0x5380`, а `0x5380` делает `b 0x2388`. Поэтому связь descriptor→inittsk→application-task setup подтверждается статикой. Параметры priority/attributes необходимо окончательно проверять по RTOS ABI; сам формат task descriptor в vendor source отсутствует.

## 4. CP15 и корректная степень знания о CPU

**Наблюдается:** код пишет восемь `c6,c0..c7` region descriptors, permissions через `c5,c0,#2/#3`, cache-region bits через `c2`, buffer-region bits через `c3`, TCM regions через `c9,c1,#0/#1`. Это contract с MPU/PMSA-подобными регионами. Получить из него положительное определение конкретной модели CPU невозможно: нужен MIDR/достоверная документация SoC.

Архитектурное сопоставление проверено по первичному [ARM946E-S TRM DDI0201D](https://documentation-service.arm.com/static/5e8e3ee588295d1e18d3aa82), §§2.3.4–2.3.12,5.2.4. В этой архитектуре c6 задаёт восемь protection regions; c5 extended permissions использует4-битные поля; c1 bits16/18 включают DTCM/ITCM,17/19 задают load mode. При ITCM load mode чтение и запись одного адреса обращаются к разным backing memories, позволяя загрузить TCM. Здесь это **модель интерпретации**, не обнаруженный CPU ID.

Поэтому прежние безусловные заявления «ARM926EJ-S + MMU» следует отозвать как неподтверждённые. Для нового исходника уместно обозначение `ARMv5-compatible / ARM946-like CP15 contract`, пока hardware identification не выполнена. ARMv5 instruction compatibility также не заменяет тестирования на конкретной ревизии core.

### 4.1 Предварительная конфигурация внутри TCM init

`0x24c8` сохраняет interrupt-mask state через `0x5384`, отключает TCM control bits16/18, вызывает `0x27c0`. Последняя сначала вызывает `0x27a8`, очищающий control bits0/2/12, затем программирует временные regions0/1 (`0x3f`,`0x37`), остальные нулём; permissions=`0x33`; cache masks=`0x0a`/`0x1e`; buffer mask=`0x0a`; включает control bits0/2/12 и выполняет c7 операции.

Не следует переносить конечную MPU карту на этот промежуточный период: она будет установлена reset-handler-ом **после** завершения TCM init.

### 4.2 Конечная конфигурация в `0x2420`

Observed descriptor writes и их **PMSA-model interpretation**:

| Region | Descriptor | Model base | Model length | AP nibble | Cache/Buff bit |
|---|---:|---:|---:|---:|---|
| 0 | `0x0000003f` | `0x00000000` | 4GiB | 3 | 0/0 |
| 1 | `0x00000037` | `0x00000000` | 256MiB | 6 | 1/1 |
| 2 | `0x4000003b` | `0x40000000` | 1GiB | 3 | 0/0 |
| 3 | `0x8000003b` | `0x80000000` | 1GiB | 3 | 0/0 |
| 4 | `0xc000003b` | `0xc0000000` | 1GiB | 3 | 1/1 |
| 5 | `0x00000017` | `0x00000000` | 4KiB | 6 | 0/0 |
| 6 | 0 | — | disabled | 0 | 0/0 |
| 7 | 0 | — | disabled | 0 | 0/0 |

AP word=`0x00633363`, записан в instruction и data extended permissions; masks cache/buffer=`0x12`. Размеры в таблице рассчитаны из observed size-field по архитектурной модели `2^(field+1)`; AP3 соответствует RW/RW,AP6 — RO/RO. Это не карта физически установленной DRAM: region1 размер256MiB не доказывает256MiB RAM, а regions2/3/4 размер1GiB не доказывают такие физические объёмы.

`0x249c–0x24ac` включает control bits0/2/12. Затем пишет c7,c5,0 и c7,c6,0 нулём. Названия cache invalidate/enable описывают архитектурную модель; реальные cache sizes и silicon side effects здесь не измерены.

## 5. TCM размеры читаются из hardware, а не зашиты

В `0x24e4` читается `MRC p15,0,r0,c0,c0,2`. Из результата:

```text
itcm_code = (register >> 6) & 0xf
dtcm_code = (register >> 18) & 0xf
normal_length(code) = 4096 << (code−3), для нормальных code3..11
```

Примеры модели: code3→4KiB,4→8KiB,5→16KiB,6→32KiB. **Реальные значения register неизвестны**; фиксировать16/32/64KiB в новой прошивке на основании этого кода нельзя. Поведение для code0/reserved нельзя заменять обычным отрицательным shift Python: это требует моделирования ARM register-shift и отдельно аппаратного контракта.

Регион ITCM задаётся через `c9,c1,#1` с base0 и size-field `itcm_code<<1`; DTCM — через `c9,c1,#0` с base`0x28000000` и field`dtcm_code<<1`.

### 5.1 DTCM clear

После установки control bits16/17 выполняется loop `0x2560–0x2568`: `stm r0!,{r2-r9}`, где все registers нули, r0=`0x28000000`, r1=`base+dtcm_length`. Шаг32 байта. Это clear DTCM, а не подтверждение физического SRAM layout всего SoC.

### 5.2 ITCM copy с одинаковыми числовыми адресами

После установки control bits18/19 выполняется loop:

```arm
0x2580: ldm r0,  {r2-r9}
0x2584: stm r0!, {r2-r9}
0x2588: cmp r1,r0
0x258c: bgt 0x2580
```

r0=0, r1=`itcm_length`. По архитектурной load-mode модели это перенос `[0,itcm_length)` из backing main memory/cache в ITCM. Он **не является бессмысленным self-copy**, несмотря на одинаковые адреса в ARM instructions. Никакой `.text source+destination` relocation loop по другим адресам в этом стартовом участке не наблюдается: основные сжатые секции размещает IPL.

Затем `0x2590–0x259c` очищает control bits16..19 и устанавливает16/18 (оба TCM enabled, load modes disabled); вызывает cache maintenance `0x2bf0`; вызывает `0x27a8` (control bits0/2/12 off), восстанавливает interrupt mask и возвращается. После этого `0x2420` устанавливает конечную MPU/cache конфигурацию.

### 5.3 Cache maintenance и сохранение IRQ/FIQ mask

`0x2bf0` сохраняет текущие mask bits, блокирует IRQ/FIQ, читает CP15 cache-type register (`c0,c0,#1`), вычисляет верхнюю границу index-loop динамически, обходит index с шагом32 и четыре upper-index группы (`+0x40000000` до wrap), выдавая `mcr p15,0,r2,c7,c14,#2`. Затем восстанавливает mask bits и возвращается.

`0x5384` читает CPSR, возвращает прежнее значение и устанавливает bits`0xc0`. `0x5394` восстанавливает эти два mask bits, сохраняя остальные текущие bits. Capstone печатает некоторые `MRS` как `apsr`; для этого ARMv5-compatible control sequence корректно учитывать весь CPSR и последующий `MSR cpsr_c`. Нельзя трактовать output-name `apsr` как доказательство ARMv7 или отсутствия control bits.

## 6. Конкретные изменения относительно старого dump

Сохранены29 изменённых декодируемых words в выбранных ranges; полный ledger — `evidence/startup/contract.json`. Числа различий полезных байтов:

| VMA range | Различающихся bytes |
|---|---:|
| `0x2000–0x2164` | 38 |
| `0x2420–0x24c8` | 0 |
| `0x24c8–0x25b4` | 7 |
| `0x27a8–0x2838` | 0 |
| `0x2bf0–0x2c50` | 5 |
| `0x52f0–0x53ac` | 2 |

Особенно показательные corrections:

| VMA | Старые bytes/interpretation | Sequential-model bytes/interpretation |
|---|---|---|
| `0x20d4` | `d1f021e3`: переключает CPU в FIQ прямо в clear-loop | `f053a0e8`: очередной32-byte zero store |
| `0x20d8` | `28d19fe5`: меняетSP через другой literal | `f053a0e8`: очередной zero store |
| `0x20dc` | `d2f021e3`: переключает IRQ mode | `f053a0e8`: очередной zero store |
| `0x2564` | `9fe551e1`: undecodable | `000051e1`: `cmp r1,r0` |
| `0x256c` | `9fe5d2e3`: `bics lr,r2,#...` | `0000a0e3`: `mov r0,#0` |
| `0x2588` | `9fe551e1`: undecodable | `000051e1`: `cmp r1,r0` |
| `0x2bf0` | `9f200fe1`: `swp r2,pc,[pc]` | `00200fe1`: reads status/CPSR |
| `0x2c4c` | `1eff2fd1`: условный `bxle lr` | `1eff2fe1`: безусловный `bx lr` |
| `0x5390` | условный `bxle lr` | безусловный `bx lr` |
| `0x53a8` | условный `bxle lr` | безусловный `bx lr` |

Эти corrections объясняются несовместимой snapshot обработкой перекрытий старого codec и делают control flow согласованным. Но это остаётся аргументом за модель, а не записью аппаратного trace.

**Что сохраняется:** reset entry0x2000, порядок modes/stacks, вызовы24c8/2420, BSS literals, kernel branch5304; конечные MPU literals2420 не изменились. **Что нужно отозвать:** статус старого b150 dump как безусловной ground truth, выводы о исполнимости старого repack по совпадению selected patch instructions, безусловный CPU labelARM926/MMU, фиксированные TCM sizes и трактовку same-address ITCM loop как no-op.

## 7. Ограничения для собственного открытого startup

Можно реализовать собственный исходный contract: vectors/stack assignment, свой `.bss` clear, interrupt masking primitives и необязательный CP15 backend с зафиксированными register encodings. Но пригодность такого backend к hardware требует отдельного проверки: MIDR/TCM/cache values, уже выполненный IPL state, memory alias map, entry/load mode, watchdog и способы получения read-only trace.

Наличие object file и корректного дизассемблирования не равняется загрузке камеры. Полноценная открытая камера дополнительно требует kernel/task integration, SoC drivers, sensor/ISP/lens/media и доказанного безопасного способа запуска. В этой работе подтверждена именно стартовая граница ответственности между IPL и приложением.
