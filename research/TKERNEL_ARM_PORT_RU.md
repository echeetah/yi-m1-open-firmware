# ARM port T-Kernel: сходство с YI M1, несовместимые ABI и реальные требования переноса

Дата: 2026-10-17. Работа выполнена офлайн по исходникам двух официальных репозиториев и уточнённой sequential-модели firmware. Камера недоступна; аппаратное выполнение и запись носителей не выполнялись. Upstream source не копировался в наш MIT firmware и не компилировался для запуска на камере.

**Вывод:** T-Kernel даёт полезный настоящий исходный kernel и близкий дизайн ARM context/dispatcher. Однако доступный порт T-Kernel2 для EM1-D512 не является готовым портом YI M1: при одинаковом размере76 байт порядок хвоста кадра отличается, normal-dispatch вызывается другим способом, TCB offsets, CPU instructions, MMU и IRQ/timer совершенно другие. ARMv7-A порт µT-Kernel3 имеет уже64-байтный frame и ещё меньше подходит как бинарно совместимая замена. Это возможные исходные базы для новой реализации, а не найденные исходники именно нашей firmware.

## 1. Источники и воспроизведение

```sh
python3 open-firmware/evidence/tkernel-armport/collect.py
```

Можно передать `--tk2` и `--mtk3`. Скрипт проверяет pinned git HEAD, SHA уточнённой `.text`, извлекает32-битные layout declarations `SStackFrame` без исполнения/компиляции upstream, сохраняет hashes/line anchors и stock ARM disassembly.

Выходы: `evidence/tkernel-armport/comparison.json`, `stock-disassembly.txt`. Необходимые входы:

| Источник | Зафиксированный commit / SHA |
|---|---|
| Официальный [tron-forum/tkernel_2](https://github.com/tron-forum/tkernel_2/tree/5778f619bdb354443551888dc2e9aa191e684da8) | `5778f619bdb354443551888dc2e9aa191e684da8` |
| Официальный [tron-forum/mtkernel_3](https://github.com/tron-forum/mtkernel_3/tree/3a838a7e44bdf28f33d401f2b9202bde424047f1) | `3a838a7e44bdf28f33d401f2b9202bde424047f1` |
| Modeled factory `.text` | `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65` |

Файлы TK2 `cpu_task.h`, `cpu_support.S`, `offset.h` прочитаны в `kernel/sysdepend/cpu/em1d/`; machine/assembly/interrupt headers — `include/*/sysdepend/tef_em1d/`. Источник board timer — `kernel/sysdepend/device/tef_em1d/`. Для µTK3 использован `kernel/sysdepend/cpu/core/armv7a/`.

В TK2 headers указаны T-License2.x и даты модификаций до2015. В проверенном µTK3 HEAD `cpu_task.h/dispatch.S` обозначены3.00.05,2021/11, а `int_asm.S` —3.00.08,2026/07; commit HEAD соответствует release3.00.08. Эти конкретные поздние файлы не могут быть исходной базой прошивки v3.2-int, выпущенной в2018. Родственные идеи/ранние предшественники могли существовать, но это не установлено сравнением.

Primary chronology firmware: локальный `research/YI-M1-firmware-3.2-int/3.2-int/Firmware v3.2-int_Release Note.txt` печатает `Release date:09/05/2018`; формат month/day подтверждается датой3.1 `12/19/2017`. Следовательно, v3.2-int —5 сентября2018;2016 — дата сборки IPL/поколение камеры, которую нельзя подставлять вместо даты текущего application firmware.

## 2. Главное: одинаковый размер frame не означает одинаковый ABI

TK2 [cpu_task.h](https://github.com/tron-forum/tkernel_2/blob/5778f619bdb354443551888dc2e9aa191e684da8/kernel/sysdepend/cpu/em1d/cpu_task.h) объявляет `SStackFrame` из19 слов. Stock create-context `0x3984` также резервирует0x4c байта. Но последние три слова переставлены:

| Offset | TK2 EM1-D512 | YI M1 modeled stock |
|---:|---|---|
| `0x00..0x2c` | r0-r11 | r0-r11 |
| `0x30` | taskmode | логический context/task mode; временно переносится через ip |
| `0x34` | r13_usr / usp | r13_usr bank transfer |
| `0x38` | r14_usr | r14_usr bank transfer |
| `0x3c` | r14_svc / placeholder | saved SVC LR / placeholder |
| `0x40` | **ip / r12** | **SPSR/CPSR** |
| `0x44` | **PC** | **final ip / r12** |
| `0x48` | **SPSR_svc** | **PC** |
| Размер |76 байт |76 байт |

Независимое доказательство stock tail:

```text
0x4ea0: LDM sp,{r0-r14}^  ; первые15слов
0x4ea8: ADD sp,sp,#0x3c
0x4eb4: LDM sp!,{lr}      ; frame+0x3c
0x4eb8: LDM sp!,{ip}      ; frame+0x40
0x4ebc: MSR SPSR_fsxc,ip
0x4ec0: LDM sp!,{ip,pc}^  ; frame+0x44,+0x48
```

TK2 `EXC_RETURN` сначала извлекает ip, затем выполняет `RFEFD sp!`, поэтому ожидает порядок IP,PC,CPSR. Перестановка нужна и в initial context builder, и во всех normal/IRQ/SVC save/restore paths; изменить только C typedef недостаточно.

### Слово `0x30` не является окончательным task R12

Stock `0x4e3c–0x4e48` перед user-bank `STM^` загружает ip из global `0xc15cb6d8`. При restore `0x4ea0` ip получает frame word12; `0x4eac–0x4eb0` записывает его обратно в тот же global; настоящий task r12 восстанавливается позже из`+0x44`. Create-context `0x3998` ставит word12=0.

Поэтому физическое описание «STM/LDM r0-r14» верно, но логическое имя word12 — context/taskmode, а не сохранённое значение рабочего r12. TK2 source подтверждает именно такой дизайн `taskmode` slot. Имена в нашей wire-структуре должны отражать этот смысл; наш `context_mode` — подходящее отдельное поле.

### Initial task arguments: важное положительное совпадение

TK2 `setup_stacd()` пишет r0=start code,r1=extended information. Stock task-start path делает то же. TK2 setup-context устанавливает taskmode, SPSR и entry с очищенным bit0; stock `0x3988–0x39a4` устанавливает0x13 либо0x33 по entry bit0 и PC=`entry&~1`. Это точное семантическое совпадение отдельных функций, но оно не устраняет несовместимый frame tail.

Ни stock reviewed builder, ни TK2 selected builder не дают доказанного безопасного C-task return trampoline через автоматическую инициализацию всех unknown registers. µTK3 ARMv7A builder, напротив, явно пишет LR=0; переносить это поведение в stock ABI без решения lifecycle нельзя.

## 3. Dispatcher: общий дизайн, другой способ входа

Положительно совпадает последовательность:

- временный bootstrap stack;
- `dispatch_disabled=1`;
- pointers current task / scheduled task;
- NULL current во время switching;
- сохранение SP в TCB;
- ожидание runnable task и optional low-power callback;
- восстановление selected SP и banked registers;
- возвращение в задачу через exception-return semantics.

Stock `0x4df4` использует temporary SP=`0xc15cb2d8`; current pointer=`0xc15bc210`; scheduled pointer=`0xc15bc200`; disable flag=`0xc15bc20c`; low-power-disable slot=`0xc1557b44`. Имена — сопоставление по назначению, addresses — наблюдаемые literals.

### Direct BL против SWI

В TK2 `cpu_status.h::dispatch()` выдаёт `SWI_DISPATCH`. `dispatch_entry` в upstream ожидает уже сформированный SWI exception-frame, корректирует SPSR slot и добавляет LR placeholder.

Stock normal entry **`0x4e18` вызывается прямым BL** и самостоятельно сохраняет ip/LR/CPSR/LR. Подтверждённые места включают `0x2fdc`, `0x3118`, `0x3210` и многие kernel API sites. Полный aligned ARM BL scan сохранён в JSON как candidates; не каждый найденный word автоматически является исполняемым code path.

Следовательно, upstream dispatcher нельзя просто направить на stock yield address: нужны либо собственный direct-call dispatcher и совместимый save-frame, либо осознанная новая SVC/syscall architecture. При полностью открытом новом runtime допустим другой внутренний ABI, но он перестанет быть бинарно совместимым с закрытыми модулями без отдельного adapter.

### TCB offsets тоже отличаются

| Поле | Stock | TK2 EM1-D512 | µTK3 ARMv7A |
|---|---:|---:|---:|
| Saved SP |`0x70`| не менее`0xb0`; зависит от config |`0x18`|
| Initial stack top |`0x6c`| не менее`0xac`; зависит от config |`0x64`|
| State byte |`0x23`|`0x2b`|`0x27`|

TK2 minimum вычисляется из его `offset.h`: `TCB_winfo=68`, WINFO variable size≥0, затем28+optional mutex/port fields+76, isstack ещё+4 перед context block. Это нижняя граница, а не выбранная vendor configuration. Совпадение общих API names не позволяет использовать stock TCB с upstream assembler offsets.

## 4. IRQ wrappers: несовместимые режимы и аргумент frame pointer

Stock цепь подтверждена в `IRQ_TIMER_CONTRACT.md`:

```text
vector0x18 ->0x5074 ->controller index/clear
 -> primary table0xc15cb6e4[index]=0x4ecc
 -> secondary table0xc15cb2d8[index]
 -> timer slot4/channel0 callback ->tick
```

Сравнение со source TK2 `inthdr_startup` / `_tk_ret_int`:

| Деталь | TK2 EM1-D512 | YI M1 stock |
|---|---|---|
| Callback-mode transition | SVC через CPSID | **IRQ** через `MSR CPSR_c,#0xd2` at`0x4ef4` |
| Outer tail перед wrapper | saved r3,IP,PC,SPSR | saved r3,SPSR,IP,PC |
| r1=sp+16 после push r0-r2 | указывает на saved IP | указывает на saved SPSR |
| Ordinary interrupt mask | PSR_A+PSR_I, модель ARMv6 | mask`0xc0`,IRQ/FIQ |
| Return instruction | RFEFD | MSR SPSR + LDM `{ip,pc}^` |
| Dispatch decision | nesting/disable/status/current-vs-scheduled | та же общая структура, иной frame/order |

Оба source paths считают nested/task-independent state, вызывают high-level handler, используют swap r3/SVC-LR bookkeeping и допускают dispatch при возврате. Это сильное сходство дизайна. Но mode bank и frame pointer имеют наблюдаемые различия; callback `(number,frame)` не является бинарно совместимым только потому, что в обоих случаях два аргумента.

Stock return path `0x4f4c` обрабатывает interrupted mode, переносит tail на SVC stack при необходимости, проверяет nesting, dispatch-disable, saved IRQ/FIQ masks и current-vs-scheduled, затем либо переключает задачу, либо exception-returns. Перенос должен покрыть этот путь целиком, включая FIQ banked-register case, а не только обычный IRQ/SVC happy path.

## 5. CPU, CP15 и board code не переносимы без адаптации

TK2 machine header явно задаёт `CPU_ARM1176`, `CPU_ARMv6`, virtual-addressing; toolchain flags — `-mcpu=arm1176jzf-s`. Его dispatcher меняет TTBR0/CONTEXTIDR, использует ASID и instruction barriers; `change_space()` делает те же действия. Используются CPS/RFE instructions и ARMv6 abort-mask conventions.

Наблюдаемый YI M1 startup, напротив, программирует8 c6 protection-region descriptors, c5 extended permissions и c9 TCM controls. Это ARM946-подобный PMSA/TCM contract; положительное CPU-ID ещё не получено. Stock dispatcher `0x4df4–0x4ec0` не содержит upstream TTBR/ASID switch и использует ARMv5-compatible MSR/LDM exception machinery.

Наш собственный `platform_cp15.S` уже реализует наблюдаемые dynamic TCM/MPU/cache effects и проверяется отдельно. Копирование EM1-D512 CP15/MMU code поверх него было бы возвратом к неподтверждённой CPU model. Если новый kernel не поддерживает multiple protection rings/MMU task spaces, эти upstream hooks нужно явно убрать/заменить на выбранную single-address-space policy.

Board timer/controller source TK2 также относится к другому железу:

| Contract | TK2 EM1-D512 source | YI M1 modeled factory |
|---|---|---|
| Timer base |`0xc0000000`|`0x22810000`,8 channels,stride16 |
| Interrupt controller base |`0xc0020000`|`0x22800000`|
| Timer IRQ numbering |54 / mapped EIT_IRQ |controller slot4; channel0 отдельно |
| Clock source |source constantsPLL3/dividers |advertised12MHz; ещё не измерено |
| Reload/count math |`period*clock/1e6 -1`|packed `(12000<<8)|0x50`; no-1 в observed path |
| Acknowledgement |EM1 IT0 mask/status registers |observed controller clear +timer-channel pending sequence |

Нельзя переносить upstream `tkdev_timer.h` register writes или IRQ54 как camera defaults. Его полезная часть — **интерфейс kernel timer-port**, который нужно реализовать через собственный проверяемый backend. Для YI пока поддержан intended nominal1ms tick по статике; measured timing/reload semantics и точная hardware acknowledgement policy неизвестны.

## 6. µT-Kernel3 ARMv7A — дополнительный reference, не closer drop-in

[ARMv7A cpu_task.h](https://github.com/tron-forum/mtkernel_3/blob/3a838a7e44bdf28f33d401f2b9202bde424047f1/kernel/sysdepend/cpu/core/armv7a/cpu_task.h) объявляет:

```text
frame+0x00..0x1c r4-r11
frame+0x20..0x2c r0-r3
frame+0x30 IP
frame+0x34 LR
frame+0x38 PC
frame+0x3c CPSR
```

Размер64 байта, а не76. Dispatcher сохраняет только callee-saved r4-r11 поверх exception-entry frame, затем возвращает caller registers и RFE. Optional FPU context, GIC handler arguments и ARMv7A interrupt architecture требуют ещё одного полноценного port layer. Совпадение generic kernel API или ready-queue policies не делает этот frame подходящим для stock 76-byte context.

## 7. Реальные варианты адаптации и нужные входные данные

Можно двигаться двумя отдельными путями:

1. **Новый port официального kernel.** Сохранить его generic scheduler/object APIs и собственный upstream TCB ABI, заменить CPU/board implementation на camera-compatible backend. Тогда приложение и драйверы строятся из открытых исходников под новый ABI. Stock binary compatibility не обещается.
2. **Собственный runtime с stock-compatible boundary.** Использовать восстановленные frame/packet/queue semantics, собственные исходники context-switch и IRQ backend. Это требует больше независимых реализаций kernel policies/API; общие upstream designs остаются reference, а не копируются под нашей MIT маркировкой.

Конкретные inputs/work items для любого пути:

- выбираемый internal frame layout и единый source of truth для C/assembler offsets;
- normal direct-call dispatch либо SVC entry, forced first-dispatch и nested-IRQ return contracts;
- task mode/protection-ring policy, Thumb entry and return behavior, task-exit trampoline;
- stack ownership, alignment, canaries/overflow policy, idle stack и interrupt stacks;
- callee-/caller-saved и FIQ-banked register tests;
- atomic critical sections и dispatch gating, включая current/next/nesting/disabled состояния;
- fixed source ABI для task-create/start и восстановленные lifecycle/ready/wait semantics;
- camera-specific controller/timer backend с precise MMIO ordering и modeled tick;
- CPU identity, CP15 dynamic values, memory aliasing и instruction-support confirmation;
- независимые deterministic host/replay tests до любых аппаратных запусков.

Hardware access сейчас недоступен; поэтому полезная ближайшая работа — разработка и differential replay source modules, а не обещание успешного camera bring-up. Наличие подходящего открытого kernel существенно уменьшает будущий объём generic RTOS работы, но не закрывает ISP/sensor/lens/media/Wi-Fi/USB drivers и не доказывает возможность безопасной загрузки полного replacement.

## Степень выводов

| Вопрос | Результат |
|---|---|
| Родство ARM context/dispatcher design с T-Kernel | Множественные конкретные семантические совпадения |
| Exact T-Kernel implementation/version в камере | Не установлена |
| TK2 EM1-D512 binary/frame compatibility | Опровергнута конкретными offsets/order/instructions |
| µTK3 ARMv7A frame compatibility | Опровергнута64/76-byte layout |
| Наличие настоящей открытой source base для нового kernel | Подтверждено pinned official sources |
| Готовый camera port или hardware boot | Отсутствует; не проверялось |
