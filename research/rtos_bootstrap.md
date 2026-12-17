# Статическая трасса запуска ядра и приложения YI M1

Дата: 17 октября 2026. Статус: ограниченный статический анализ новых `.text/.rodata/.data`, без исполнения и без доступа к камере.

## Вывод

Переход `0x2088 → 0x5304` и цепочка до создания начальной задачи и приложения подтверждаются инструкциями и связанными данными. При этом прежнее описание «μITRON 4.0, scheduler 0x198980, 31 подсистемная задача» слишком сильное. `0x198980` — последовательность инициализации объектов, создания/старта начальной задачи и перехода к настоящему первому dispatch `0x4DF4`. В просмотренной функции подсистем существуют **34 статических места создания**, некоторые условные; это не число задач при реальной загрузке. Точная реализация/версия RTOS и её публичные имена API пока не установлены.

Открытый runtime можно начинать с наблюдаемой модели task packet, ready queues и ARM context frame. Для запуска на камере ещё нужны подтверждённый вход/память, IRQ/tick, allocator и аппаратные зависимости. Таблица закрытых адресов сама по себе таким runtime не является.

## Первичные входы и воспроизведение

```sh
python3 open-firmware/tools/trace_rtos.py
```

Входы `open-firmware/derived/factory-sequential/{text,rodata,data}.decompressed` имеют точные длины из связанной `.secinfo`: 4445304/5703196/339536. Скрипт сверяет размер и SHA с `provenance.json`; модель декодирования `sequential-zero-ring-v1` сохраняет статус **hardware_equivalence=not_verified**. Это улучшенная проверяемая модель, а не наблюдение реальной RAM камеры.

Доказательства в `open-firmware/evidence/rtos/`:

- `bootstrap.json`: SHA всех входов, copied provenance, выбранные ranges, прямые edges, разрешённые initializer callbacks, task descriptors и 34 creation candidates.
- `instructions.json` и `disassembly.txt`: адрес каждой инструкции, **смещение в распакованном файле**, raw bytes, Capstone decoding, адрес/байты/значение каждого PC-relative literal.
- `graph.dot`: ограниченный граф; пунктир означает literal-resolved indirect calls, точки — вывод перехода к задаче по её сохранённому контексту.
- `external_sources.json`: первичные TRON документы и границы сравнения.
- `verification.log`: результат воспроизведения.

Всего сохранены 1093 инструкции из 33 явно заданных диапазонов, 282 прямых call/branch edges и 15 initializer callbacks. Эти числа характеризуют покрытие выбранных участков; это **не** полный call graph прошивки. Границы выбирались по коду и return/branch, literal pools не включались в граф как инструкции.

Адреса `.text` ниже — VMA; decoded-file offset = VMA−0x2000. Для `.rodata` offset = VMA−0x43F800, для `.data` offset = VMA−0xC09B0000. Это не offsets compressed stream и не адреса IPL.

## Ограниченный граф до приложения

```mermaid
flowchart TD
  E["0x2088: B 0x5304"] --> K["0x5304: kernel entry"]
  K --> P["0x5320: pre-kernel init"]
  P --> H["0x232C: platform setup"]
  P --> A["0x4594: heap structure init"]
  K --> I["0x198980: object initializers"]
  I --> C["15 callbacks via 0x19896C BLX r0"]
  I --> T["Create/start descriptor 0x43F914"]
  T --> D["0x4DF4: first dispatch"]
  D -. "saved PC / static inference" .-> B["0x52F0: initial task"]
  B --> L["0x5340: late init 0x197804"]
  B --> M["0x2388: create/start app task"]
  M -. "entry in task packet" .-> APP["0xDBAC: application entry"]
  APP --> S["0xDD54 -> 0xDEB4"]
  S --> N["0x1412C: subsystem task creation"]
```

Сохраняются дополнительные prerequisites/ветви, отсутствующие на компактной схеме. Например `0x2388` после старта приложения входит в служебный бесконечный цикл, а `0x52F0` может быть вытеснена более приоритетной задачей. Стрелки не означают, что такие ветви уже наблюдались на железе.

## 1. Entry и pre-kernel stage

`0x5304`:

```
VMA      decoded offset  bytes       instruction
00005308 00003308        040000eb    BL  0x5320
0000530c 0000330c        08009fe5    LDR r0,[pc,#8]
00005310 00003310        9a4d06eb    BL  0x198980
literal 0x531c:         14f94300    r0=0x43f914
```

`0x5320` вызывает `0x232C`, проверяет отрицательный результат, затем вызывает `0x4594`; отрицательный результат уводит в `0x53AC`, где `fe ff ff ea` — branch на себя. Это явная fail-stop ветвь, а не доказательство watchdog reset/recovery.

В `0x232C` видны запись 0 в `[0x30009010]`, вызовы `0x5B0C`, `0x54EC`, `0x2924`, чтение `[0x30009000]` и запись результата в RAM `0xC1400008`. Физическое имя блока 0x30009000 и полная семантика этих трёх callees здесь не установлены. `0x4594` строит структуры allocator/free lists; он читает указатели по `0xC15CB6E0`, `0xC15CB6DC` и пишет состояние по `0xC15CA5CC`. Отдельный [startup contract](startup_contract.md) устанавливает происхождение этих границ: handler до входа ядра записывает `0xC16D7BA0` / `0xC18120A0` по этим адресам. Их аппаратная адресация и последующая полная семантика allocator остаются отдельной проверкой.

## 2. Инициализаторы объектов: не guessed table

`0x198980` сохраняет pointer начального task packet в r4, вызывает маскирование IRQ/FIQ через `0x5384`, а затем **кодом** загружает 15 функций из literal pool. Для каждого устанавливается r1 на inline диагностическое имя, r0 на callback, вызывается `0x19896C`. В ней:

```
0x198970 (offset0x196970): 30 ff 2f e1  BLX r0
0x198974:                00 00 50 e3  CMP r0,#0
0x198978:                8b b2 f9 bb  BLLT 0x53ac
```

Имя — доказанный диагностический label, назначение всей callback-функции по имени не считается полностью раскрытым. r0 при входе callback ещё содержит её собственный адрес; r1 содержит имя. Это наблюдаемая подготовка регистров, а не доказательство публичного C-прототипа.

| Label | Callback VMA | Literal VMA |
|---|---:|---:|
| cpu | `0x50F8` | `0x198A6C` |
| tkdev | `0x199E70` | `0x198A78` |
| task | `0x3894` | `0x198A84` |
| semaphore | `0x198B78` | `0x198A94` |
| eventflag | `0x19564C` | `0x198AA4` |
| mailbox | `0x1996D8` | `0x198AB0` |
| messagebuffer | `0x195D50` | `0x198AC4` |
| rendezvous | `0x199674` | `0x198AD4` |
| mutex | `0x4648` | `0x198AE0` |
| memorypool | `0x1978CC` | `0x198AF0` |
| fix_memorypool | `0x1982E4` | `0x198B04` |
| cyclichandler | `0x196904` | `0x198B18` |
| alarmhandler | `0x196E30` | `0x198B2C` |
| subsystem | `0x196638` | `0x198B3C` |
| timer | `0x4074` | `0x198B48` |

Это 15 **вызовов инициализации**, не автоматически 15 free lists или 15 hardware peripherals. Например `tkdev` callback 0x199E70 просто возвращает 0, а `cpu` 0x50F8 записывает callback 0x5004 в структуру RAM+0x290. `timer` 0x4074 использует interrupt-like регистрацию через 0x55B0 и деление частоты; точные tick frequency/units и MMIO ISR ещё требуют отдельной трассы.

После callbacks `0x198A44` вызывает task creator 0x2EAC с сохранённым packet; `0x198A54` — task starter 0x312C с r1=0. Отрицательный результат уводит в fail-stop 0x53AC. Затем literal 0x198B4C даёт **0x4DF4**, и `0x198B50: BX r0` передаёт управление первому dispatch.

## 3. Начальный task packet

`.rodata` VMA `0x43F914`, decoded file offset `0x114`, 32 байта:

```
00 00 00 00  01 00 00 00  f0 52 00 00  1e 00 00 00
00 04 00 00  69 6e 69 74  74 73 6b 00  00 00 00 00
```

| Packet offset | Значение | Установленная семантика |
|---|---:|---|
| +0 | 0 | Extended information: копируется в TCB+0x0C, затем в saved r1 |
| +4 | 1 | Raw attributes: проверяются и копируются в TCB+0x10 |
| +8 | 0x52F0 | Entry pointer: TCB+0x14, затем saved PC |
| +12 | 30 | Priority 1..32, сохраняется как zero-based 29 |
| +16 | 1024 | Размер выделяемого task stack |
| +20..27 | `inittsk\0` | Inline name candidate; creator 0x2EAC в просмотренном коде эти 8 байт не использует |
| +28 | 0 | Alternate stack pointer: читается только при attribute bit 0x20 |

Это один явно переданный packet. По нему нельзя утверждать, что все задачи определены статической ROM-таблицей. Task ID получается из allocator; ID 1 ожидается из порядка free list, но runtime ID не наблюдалось и не обещается для иных стартовых состояний.

## 4. Task create/start и внутреннее состояние

Функция `0x2EAC` принимает один pointer в r0 и возвращает allocated ID либо отрицательное число. Она:

1. Проверяет attributes из packet+4 против raw mask `0xFFFFFCDE`.
2. Проверяет priority в диапазоне 1..32 и stack size ≥256.
3. Выравнивает размер stack до 8 байт. При bit 0x20 использует packet+28 вместо allocator `0x4478`; при этом размер должен быть уже выровнен.
4. Под маской IRQ/FIQ берёт TCB из free list `0xC15BC204`; копирует packet+0,+4,+8 в TCB+0x0C,+0x10,+0x14; priority−1 — в байт+0x20; stack top — в+0x6C.
5. Вызывает `0x3940`, которая пишет internal state byte **8** в TCB+0x23 и создаёт saved context.

Функция `0x312C` принимает task ID в r0 и start argument в r1. Lookup: `TCB = 0xC15BC2B0 + ID*0x74`, проверяются ID 1..500. При internal state 8 она записывает start argument в saved frame+0 и extended information в saved frame+4, затем `0x39B0` переводит TCB в ready queue. Это подтверждает порядок входных регистров задачи: **r0 = start argument, r1 = extended information**. Numeric state 8 — внутреннее представление; его нельзя автоматически назвать публичной константой `TTS_DMT`.

Pool initializer `0x3894` обнуляет current/ready pointers, создаёт 32 queue heads, затем 500 TCB по 0x74 байта. Первый реальный TCB по `0xC15BC324` соответствует ID 1; база `0xC15BC2B0` используется формулой lookup с reserved ID 0. Это два разных адреса.

| Состояние/структура | Адрес/смещение | Доказательство |
|---|---:|---|
| Ready task pointer | 0xC15BC200 | Literals 0x3CD8,0x50E4; update в ready insertion |
| Current task pointer | 0xC15BC210 | Literals 0x3CDC,0x50DC; dispatch пишет selected TCB |
| Ready queue state | 0xC15BC214 | Literal 0x3CE0; loop 32 heads |
| Free TCB list head | 0xC15BC204 | Literal 0x3CE8; create извлекает голову |
| TCB state byte | +0x23 | 0x3944 пишет 8; 0x31A8 читает; 0x39C4 пишет 1 |
| Saved stack pointer | +0x70 | Context init 0x39A8 / dispatch 0x4E90 |
| Stack top | +0x6C | Create 0x2F88 / context init 0x397C |

Все инструкции и значения литералов доступны в `evidence/rtos/instructions.json` по указанным VMA. Это подтверждает поле и операции над ним; полное описание всех waiting/suspended transitions в данный анализ не входит.

## 5. Saved context и настоящий первый dispatch

`0x3940` резервирует **0x4C bytes** ниже stack top. В saved frame+0x40 записывается CPSR 0x13 либо 0x33 по bit 0 entry; в+0x48 — entry&~1; в TCB+0x70 — указатель saved frame. Это ARM supervisor либо Thumb supervisor context; модель ARM core из этого не устанавливается. Не все general registers и return LR инициализируются в данном участке: нельзя обещать автоматический безопасный выход из произвольной C-задачи.

`0x4DF4` ставит служебный stack из literal `0x50D4 = 0xC15CB2D8`, устанавливает dispatch state, очищает current pointer и делает `MSR CPSR_c,#0x13` перед loop выбора ready task. `0x4E8C` сохраняет selected TCB в current pointer; `0x4E90` загружает его saved SP; `0x4EA0` восстанавливает banked context; `0x4EBC` переносит saved CPSR в SPSR; `0x4EC0` восстанавливает PC через exception-return form LDM.

Это реальный механизм, который связывает task packet entry с переходом к задаче. Статическая причинная цепочка установлена; запуск на железе не наблюдался. Пустая ready queue приводит к loop `0x4E68..4E88` с callback `0x2370`, которая в данном образе просто делает BX LR. WFI idle, динамическое энергосбережение или watchdog reset из этого не следуют.

## 6. Initial task → main application

`0x52F0` вызывает `0x5340`, затем `0x5380 → 0x2388`. `0x5340` вызывает `0x197804` и stub `0x2360`. Назначение всех операций `0x197804` здесь не раскрыто; этот late init является отдельной зависимостью, а не повторным запуском scheduler.

`0x2388` копирует 32 zero bytes из `0x43F800` на stack и переписывает первые 5 words:

```
extended_information = 0
attributes = 1
entry = 0xDBAC       (literal 0x2414 = ac db 00 00)
priority = 18
stack_bytes = 0x5000 = 20480
```

Затем вызывает creator `0x2EAC`, сохраняет ID в RAM **0xC09B0624**, проверяет результат ≥0, вызывает starter `0x312C` со start argument 0. Начальное слово `.data` для этого ID slot — `0xFFFFFFFF`. После этого вызывает get-current-ID-like `0x367C`, сохраняет результат в `0xC09B0614` и входит в loop `0x23F0`. При ошибке создания уходит в отдельный spin `0x23D4`.

Правила preemption видны в `0x39B0`: меньший zero-based priority выбирается раньше; поэтому main priority 18 выше initial priority 30. Точное время вытеснения зависит от маски прерываний и dispatch state.

`0xDBAC` сначала вызывает несколько app/platform services, затем `0xDD54 → 0xDEB4 → 0x1412C`. Callsite подсистемного spawner — **0xDEEC**, bytes `8e 18 00 eb`, decoded offset `0xBEEC`. Это подтверждённая цепочка, а не прямой BL из `0xDBAC` к `0x1412C`.

## 7. Подсистемные задачи: 34 static creation sites

`0x1412C..0x145F0` содержит 31 прямой BL `0x2EAC` и 3 BL wrapper `0x153AC`. Wrapper сохраняет alternate stack pointer в packet+0x1C и вызывает тот же creator.

Константы ниже извлечены ограниченным linear context pass: он следит за MOV/LDR literal/stack STM, использует точно проверенную summary helper `0xF67B0` (`MOV r0,r5; MOV r1,r6; MOV pc,lr`), но **не исполняет ветви**. Это кандидаты; полная path feasibility не заявляется. Именно поэтому названы статические места создания, а не реально запущенные задачи.

Имена и назначение задач не выводятся из одних entry addresses. Все ID destination slots, которые разрешились в `.data`, изначально равны `0xFFFFFFFF`. Packet priority/stack/entry полезны для восстановления API, но ни одна задача не объявляется H.264 hardware engine без дальнейшего трассирования её тела.

| Create site | Entry candidate | Priority | Stack bytes | Alternate stack candidate |
|---:|---:|---:|---:|---:|
| `0x14154` | `0x33660` | 20 | 5120 | — |
| `0x14194` | `0x398BC` | 15 | 13312 | — |
| `0x141B4` | `0x39AFC` | 16 | 13312 | — |
| `0x141D4` | `0xF6A94` | 13 | 17408 | — |
| `0x141F4` | `0xFDD2C` | 17 | 10240 | — |
| `0x1421C` | `0xF5C90` | 15 | 10240 | `0xDDE45C00` |
| `0x14244` | `0xF5D3C` | 19 | 12288 | `0xDDE48400` |
| `0x1426C` | `0x153DC` | 17 | 6144 | — |
| `0x14290` | `0x156B4` | 17 | 6144 | — |
| `0x142B4` | `0x156B8` | 17 | 6144 | — |
| `0x142D4` | `0x157FC` | 17 | 4096 | — |
| `0x142F4` | `0x109D80` | 12 | 1792 | — |
| `0x14320` | `0x34FB28` | 14 | 47104 | `0xDE973C00` |
| `0x14340` | `0x343CE4` | 14 | 8192 | — |
| `0x14360` | `0x343FFC` | 13 | 8192 | — |
| `0x14380` | `0x3462DC` | 20 | 9216 | — |
| `0x143A8` | `0x341ED8` | 19 | 5120 | — |
| `0x143D0` | `0x34CA94` | 19 | 5120 | — |
| `0x143F8` | `0x32EC58` | 16 | 9216 | — |
| `0x14414` | `0x3462DC` | 20 | 9216 | — |
| `0x14434` | `0x3414CC` | 15 | 9216 | — |
| `0x14454` | `0x32DDCC` | 17 | 3072 | — |
| `0x14474` | `0x100478` | 13 | 1280 | — |
| `0x14494` | `0x2F3010` | 13 | 4096 | — |
| `0x144B4` | `0x2F3394` | 13 | 4096 | — |
| `0x144D4` | `0x2EF9BC` | 17 | 2560 | — |
| `0x144F4` | `0x395E64` | 7 | 4096 | — |
| `0x14514` | `0x3EA16C` | 7 | 5120 | — |
| `0x14534` | `0x3EA204` | 7 | 5120 | — |
| `0x14554` | `0x39AA94` | 26 | 1280 | — |
| `0x14574` | `0x3572A4` | 13 | 21504 | — |
| `0x14594` | `0x358ED0` | 13 | 21504 | — |
| `0x145B4` | `0x3548D8` | 16 | 21504 | — |
| `0x145D4` | `0x97CCC` | 16 | 1536 | — |

Список включает повтор entry `0x3462DC`, условную ветвь перед `0x14194` и другие возможные варианты. В `0x1412C` нет BL `0x312C`: создание dormant tasks и активация — разные операции. Дальнейшие application stages нужно довести до start calls, прежде чем считать этот список фактической runtime иерархией.

## 8. Сверка REA и идентичность RTOS

Основной аудитор отдельно получил REA/Ghidra анализ mapped ELF из тех же данных. Успешные доказательства:

- `evidence/main-analysis/rea-task-context.json`, Evidence `ev_21174f38365975cb0edf42f9ffe2c4204aa3353f415ccae7ea6e42a660cc2256`: `0x3940`, saved SP/context/state 8.
- `evidence/main-analysis/rea-task-create.json`, Evidence `ev_d8907f2a53325ca7c8f568ae374f6fd1c3c2a9dec1081e73e8b7d4c652eb5e2d`: `0x2EAC`, single pointer, allocated ID, priority/stack checks.
- `evidence/main-analysis/rea-task-start.json`, Evidence `ev_7375e3de00f46c618cfe3b9211a27ac1a87160fa4f8d7e84e8863be7313ea11e`: `0x312C`, internal state 8, saved r0/r1.

Я не открывал и не менял общий MCP target. `rea-first-dispatch.json` содержит ошибку «No procedure exists 0x4df4»; это не успешное REA доказательство. First dispatch подтверждается локальными байтами Capstone. Автоматический импорт ARMv7 или тип `undefined` из Ghidra не определяют CPU или настоящий C ABI.

[Официальная μITRON 4.0 specification, стр. 85–86](https://www.tron.org/wp-content/themes/dp-magjam/pdf/specifications/en_US/TEF024-S001-04.03.00_en.pdf) различает `cre_tsk(ID, packet*)` и `acre_tsk(packet*)`. Наш one-pointer creator по наблюдаемому поведению ближе к варианту с автоматическим ID; старое имя `cre_tsk` нельзя переносить в SDK как доказанный standard ABI.

[Официальная T-Kernel 2.0 specification](https://www.tron.org/wp-content/themes/dp-magjam/pdf/t-kernel_2.0/html_en/tkernel_os_functions.html) также описывает one-pointer creator и prefix extended information / attributes / entry / priority / stack size, сходный с наблюдаемым. Это сравнительная гипотеза, не идентификация T-Kernel 2.0: поля, attribute bits, internal state, пределы приоритетов и vendor extensions требуют сверки. Наличие 15 labels и `inittsk` не доказывает точную версию μITRON.

## 9. Что требуется открытому runtime

| Компонент | Что уже установлено | Следующая обязательная проверка/реализация |
|---|---|---|
| Entry/handoff | Branch в 0x5304, связь с initial task | Реальный CPU mode, stack, exceptions, mapping и hardware-equivalent decoded bytes |
| Task packet | Offsets 0..16 и alternate stack+28, entry args r0/r1 | Open API с честными vendor flags; проверка совместимости отдельно |
| Allocator | 8-aligned stack через 0x4478; pre-init 0x4594 | Происхождение heap boundaries, open allocator, exhaustion/cleanup |
| Scheduling | 32 ready queues, priorities 1..32, TCB 0x74, saved SP+0x70 | Независимые ready/wait transitions, атомарность и dispatch tests |
| Context | ARM/Thumb saved PC/CPSR, 0x4C frame | Безопасные enter/exit trampolines, IRQ/FIQ banked states, stack guards |
| Tick/interrupts | Init callback 0x4074, регистрация 0x55B0 | MMIO timer/IRQ controller, частота, единицы таймаутов, acknowledge/reload |
| Kernel IPC | 15 инициализаторов и конкретные entry points | Независимые semaphores/flags/queues после проверки семантики |
| App bootstrap | DBAC → DD54 → DEB4 →1412C, 34 creation sites | Активация созданных задач, полный driver dependency graph, замена закрытых callees |

Следующий практический шаг — проверяемая открытая модель task packet/context/ready queue с host tests. Затем возможен RAM-only bring-up, когда независимо подтверждены handoff, IRQ и память. Настоящий open runtime не должен зависеть от вызовов закрытых `0x2EAC/0x312C` как единственной реализации.
