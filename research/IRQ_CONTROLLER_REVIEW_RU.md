# Controller read/ack ABI и независимый review open IRQ

Статический read/ack ABI восстановлен до конкретных адресов и side effects. Прямой собственный ARM leaf read/ack пригоден для **ограниченного offline сравнения IRQ entry**, если он поддерживает все четыре banks, complement-mask write и явно фиксирует binding. Он не заменяет controller initialization, chip TRM или аппаратное подтверждение acknowledge semantics. Код только с `ack_address=0x22800004` неверен для индексов 32–127.

## Источник и воспроизведение

Corrected software-model text `open-firmware/derived/factory-sequential/text.decompressed`, VMA `0x2000`, SHA256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`; factory container SHA256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`. Hardware identity software decode остаётся отдельным вопросом.

```sh
python3 open-firmware/evidence/irq-controller-review/export_controller.py
```

`controller.json` содержит полные bytes/instructions/literals reviewed windows и 128 арифметических vectors. `controller.txt` — читаемое представление. Никаких camera/MMIO/network действий. Соседний отчёт `IRQ_RETURN_CONTRACT_RU.md` устанавливает stack/return ABI.

## Binding: не перепутать 0x5AAC и 0x5AE8

`0x5AE8 MOV r1,#0x22800000; 0x5AEC STR r1,[r0]; 0x5AF0 BX lr` устанавливает **controller** binding. `0x5B10` загружает r4=`0xC14DE47C`; `0x5B18 MOV r0,r4; 0x5B1C BL 0x5AE8` записывает controller base в RAM `0xC14DE47C`.

`0x5AAC..0x5AE4` устанавливает **другие массивы timer/peripheral bases**: При r0 первая группа offsets +0/+4/+8/+0xC = `0x22810000`/`0x22A10300`/`0x22B10500`/`0x22910100`; при r1 вторая группа = `0x22810080`/`0x22A10400`/`0x22B10600`/`0x22910200`. Это literal-derived адреса, не controller offsets. Controller read/ack этот helper не вызывают. В частности, `0x5AF4=0x22810000` — timer channel base, а не controller base.

Controller initialization `0x5B0C` также выполняет clock prep `0x5878`, zero 128 handler pointers через `.data[0xC09B0030]`, packed-byte configuration `0x6E`, control register RMW, zero writes четырём bank arrays и другим offsets, write1 в base+`0x1A0`. Поэтому direct read/ack leaf — не самостоятельный hardware driver initialization.

## Read ABI: 0x5E94–0x5EA4

| Anchor | Instruction / effect |
|---|---|
| `0x5E94` | r1=`0xC14DE47C` из literal `0x5EA8` |
| `0x5E98` | r0=read32(r1): runtime controller base |
| `0x5E9C` | r0=read32(r0): один MMIO load |
| `0x5EA0` | r0 &= `0x7F` |
| `0x5EA4` | BX LR |

Входных аргументов нет. Результат 0–127. Clobber r0/r1; остальные registers и CPSR flags этим helper не изменяются (AND без S). Нулевой binding не проверяется: он привёл бы к read32(0), а не к return error. Upper controller register bits не передаются caller.

## Ack ABI: 0x5E18–0x5E48

Вход r0=index. Сохраняются r4/r5/LR; r0–r3/r12 и condition flags могут измениться. Возвращаемое значение **не считать index или документированным status**.

1. `0x5E18` PUSH `{r4,r5,lr}`, r5=`0xC14DE47C`.
2. `0x5E20 → 0x5ED8`: r4=input index; `0x5818` читает base из `[r5]`, `CMP base,#0`.
3. `0x5E24 CMPNE r4,#0x80; 0x5E28 POPHS ...`: при base=0 CMPNE пропущен, сохранён Carry=1 от `CMP 0,#0`, поэтому возвращает без MMIO. При binding!=0 unsigned index>=128 также возвращает без MMIO; отрицательные values трактуются unsigned и отклоняются.
4. `0x5E2C BL 0x5384`: фиксирует CPSR в r0 и устанавливает I/F=1. Не меняет mode/T/other control bits.
5. `0x5E30 → 0x5F10`: для допустимых индексов r1=index>>5, r2=base+4. Заводская последовательность ASR/ADD/ASR реализует signed quotient helper; при уже проверенном 0..127 результат равен unsigned >>5.
6. `0x5E34..0x5E40`: r3=`~(1u << (index&31))`, **один STR** по `base+4+4*(index>>5)`; read-modify-write этого pending bank здесь нет.
7. `0x5E44 BL 0x5394` восстанавливает исходные I/F из r0, сохраняя текущие остальные CPSR control bits; POP возвращает caller.

| Index | Write address | Value examples |
|---|---|---|
| 0–31 | `0x22800004` | index0=`0xFFFFFFFE`; index31=`0x7FFFFFFF` |
| 32–63 | `0x22800008` | index32=`0xFFFFFFFE`; index63=`0x7FFFFFFF` |
| 64–95 | `0x2280000C` | index64=`0xFFFFFFFE`; index95=`0x7FFFFFFF` |
| 96–127 | `0x22800010` | index96=`0xFFFFFFFE`; index127=`0x7FFFFFFF` |

Complement-mask write наблюдается статически. Название «ack» принято по call flow; W0C/latch/edge/level/EOI и ordering side effects без matched TRM и hardware остаются **интерпретацией**. В reviewed helper нет DMB/DSB/CP15 drain, дополнительных peripheral clears или readback. Их нельзя добавить в equivalence oracle и одновременно утверждать точное соответствие заводскому helper.

## Slot 31 и порядок операций

`0x5090 BL read; 0x5094 PUSH index; 0x5098 BL ack; 0x509C POP lr` — acknowledge выполняется **до** проверки специального slot. `0x50A4 CMP lr,#0x1F; 0x50A8 BEQ 0x50C8` пропускает handler slot31, но не предыдущую acknowledge запись `0x22800004 ← 0x7FFFFFFF`.

Из этого нельзя установить, что 31 — физическая «spurious IRQ line» или что все прочие индексы соответствуют конкретным pins. Подтверждается только software special-case 31. Проверка `0x50B0 CMP ip,#0` проверяет загруженный literal table base, не handler pointer; null handler затем уходит в BX0.

## Достаточность собственного leaf для verifier

Для функционального сравнения полного entry при искусственно заданном IRQ exception context достаточно read32(`0x22800000`)&127 и valid-index write по формуле четырёх banks **при следующих declared границах**:

- Binding заранее равен `0x22800000`, initialization не проверяется; собственные RAM globals/table layout могут отличаться, mapping явный.
- Verifier начинает с корректных CPSR_irq/SPSR_irq/LR_irq и distinct banked SP/LR/r8–r12; если он не подаёт реальную virtual CPU interrupt line, такое создание entry context нужно назвать synthetic.
- MMIO read value и pending-bank memory — synthetic fixture, не модель реальной controller arbitration/ack hardware. Сравнивать точные адрес/ширину/значение/порядок access, не только конечные bytes memory.
- Original factory helpers должны реально исполняться; function-skip hooks, подмена ACK register write на callback и ручное продвижение PC сужают утверждение.
- Собственный leaf может clobber меньше scratch registers, чем factory ack: entry восстанавливает r0–r2 после call, primary handler r3/r12 также overwrites, branch устанавливает новые flags; сравнивать task-visible contract. Если проверяется exact helper ABI или промежуточные состояния, сравнение должно учитывать различия.
- Factory ack создаёт временное I/F-masked окно даже при входе IRQ с F=0. Пропуск этого окна может быть функционально неразличим без injected FIQ, но **не** доказывает equivalence races/interrupt masking. IRQ entry уже имеет I=1, F сохраняется от interrupted CPSR.
- Индексы 0,31,32,63,64,95,96,127 и high-bit raw read values нужны для проверки boundaries; лучше все 128. Отдельно binding0 и invalid input для standalone ACK helper, если он экспортируется; read base0 не имеет безопасного error contract.

## Review собственных исходников

На момент первичного controller audit новых IRQ asm/verifier ещё нет; normal dispatcher `firmware/src/dispatch.S` и `tools/verify_dispatch.py` сами объявляют IRQ вне scope. Они не являются подтверждением нового IRQ. Результаты независимого read-only review новых файлов будут добавлены ниже после появления и проверки конкретного hash.

### Первичный read-only review open asm и C binding

Проверены `firmware/src/irq.S`, `irq_state.c`, `include/m1_irq.h`, обновлённый `dispatch.S` и compiled `irq.o`/`irq_state.o` из `evidence/irq-initial-build`. SHA256 конкретного snapshot: `evidence/irq-controller-review/own_initial_review_snapshot.json`; compiled instructions/relocations: `own_irq_initial_objdump.txt`, `own_irq_state_initial_objdump.txt`. Исходники и parent build не изменялись. Pending rename `m1_irq_restore` → `m1_irq_restore_masks` на смысл reviewed instructions не влияет, но новый binary требует нового hash/build verification.

**Критического статического расхождения в reviewed entry/wrapper/return не найдено.** Это результат ограниченного source/object review, пока не CPU verification.

| Open source anchors (первичный snapshot) | Независимая проверка |
|---|---|
| `irq.S:15–26` | LR correction−4, save interrupted PC/r12/SPSR/r3 и временный r0–r2/index stack совпадают с factory frame |
| `irq.S:27–37` | ACK выполнен до slot31 skip; raw continuation ADR вычисляет инструкцию после BX, затем SWP восстанавливает r3 |
| `irq.S:49–82` | mode-token, callback index/status-pointer, control `0xD2`, depth++/--, r0–r2 restore и SWP соответствуют wrapper |
| `irq.S:89–109` | Banked SVC LR сохраняется после mode switch; r2 защищён; original source frame переносится на SVC stack и IRQ SP освобождается |
| `irq.S:114–135` | Точные zero gates depth/disabled, saved I/F check, current!=next, branch к exception entry; exception return через SPSR и LDM^ |
| `dispatch.S:34–49` | Hidden `m1_dispatch_from_exception` расположен **после** normal 16-byte frame construction и перед guard/current full save; собственный TCB field offset0 осознанно отличается от factory +0x70 |
| `irq.S:142–165` | Read &127, index>>5, bitindex&31, complement STR для всех banks; masked write window и mask restore без изменения mode |
| `irq_state.c:17–30` | IRQ/FIQ exclusion, wrapped publishing secondary→primary, clearing primary→secondary, mask restore; compiled C сохраняет этот порядок volatile stores |
| `irq_state.c:11–15` | Reject index>=256 (`-17`), attrs с bits кроме bit0 (`-11`); принимает NULL handler как low-level factory API |

Compiled single-register PUSH/POP иногда представлены STR/LDR with pre/post-index, factory — STM/LDM с одним register. Они имеют одинаковый stack/result в проверяемом valid aligned memory contract; это не побайтовая копия opcode и не источник ошибки сам по себе. Source ADR LR скомпилирован в ADD LR,PC,#0, что даёт правильный continuation после BX без изменения flags.

Выявлены **границы API**, требующие документации/тестов, а не установленные дефекты IRQ-пути:

- `irq.S:150–166` — own ACK не проверяет index<128 и binding0; direct base фиксирован. В `m1_irq_entry` это безопасно относительно bounds благодаря `AND #127`, но standalone exported symbol нельзя объявлять эквивалентом guarded factory API на произвольных r0. Желательно считать его internal leaf с явным precondition.
- `m1_irq.h:36–39` требует initialized IRQ/SVC stacks, но для wrapped C callback нужно явно **IRQ stacktop%8==0**. Из assembly callback SP=entry_IRQ_SP−40. Сохранение callback'ом alignment не исправит ошибочно заданный начальный IRQ SP.
- `m1_irq_wrapper` и `_preframed` — exception-specific entry points, не обычные функции C ABI, несмотря на `void ... (void)` декларации. Direct C-call и путь128..255 не имеют подтверждённого usable source-frame contract; в текущем scope это таблица/assembly scaffold, не validated software interrupt delivery.
- `m1_irq_bind` сознательно не выполняет deferred dispatch при восстановлении masks. Это documented отличие от vendor scheduler integration, не доказательство полного API equivalence. Controller line enable/disable, приоритеты, vector install, memory/cache attributes и SoC init также остаются за caller/platform.
- Attr0 publishing не очищает старый secondary slot. Это соответствует reviewed vendor behavior; primary attr0 больше не обращается к secondary. Null descriptor очищает оба.
- Нет new null-handler/current protection сверх factory contract. Невалидные registrations и bootstrap states должны быть отрицательными тестами/явными предпосылками, а не «успешными аппаратными сценариями».

Pending CPU verifier должен проверять exact MMIO access trace (address,size,value,order), all128 indexes, slot31, ARM/Thumb secondary и interrupted status, raw ABI preservation, four gates, exception branch save/restore и nested IRQ. Одни конечные globals/обычная очередь задач не доказывают это. IRQ-over-dispatch unmasked save window, actual interrupt delivery и FIQ остаются отдельными интеграционными рисками даже при успешных synchronous emulator cases.

### Независимый review CPU verifier: найденные пробелы и их устранение

Проверены `tools/verify_irq.py`, `tools/build_irq_fixture.py`, `tests/irq_harness.S/.ld`, actual source/object integration. Итоговый inspected verifier SHA256 **`986c3771ea20c4fa53f23a3c7a5139c4c778ef34464242eb137e6f5ca1d6184f`**; manifest всех reviewed sources — `evidence/irq-controller-review/coverage_review_snapshot.json`. Финальные parent reports `evidence/irq-final-arm946.json` и `irq-final-arm926.json` имеют этот же hash; оба сообщают pass 207 ordinary profiles, nested scenario, 12 save-window scenarios и 224 binding profiles. Это два CPU models одного Unicorn engine, а не два независимых аппаратных доказательства.

При review выявлены три конкретных omission в ранней версии assertions. Parent исправил их в текущем verifier; ниже **не список незакрытых bugs текущей IRQ assembly**.

| Исторический omission | Guest-only контрпример | Текущее разрешение |
|---|---|---|
| `assert_common/result` проверяли saved_frame slot, но не все bytes TASK_A/TASK_B | В secondary callback две scratch-clobber инструкции заменены на `LDR ip,[r4,#4]; STR r0,[ip,#4]`: лишний store `TASK_B+4 ← 0xDEAD0000`. Register/stack ABI соблюдён, projected CPU/frame/global/MMIO result совпадает с factory, а descriptor повреждён | `verify_irq.py:148–152` проверяет все `0x74` bytes обоих descriptors с разрешённым изменением только соответствующего saved_frame slot; current verifier отвергает mutation |
| Binding tests не проверяли r4–r11/SP | Guest `POP {r4,r5,r6,pc}` заменён на `POP {r4,r5,r7,pc}`: stack size/status/table/masks не меняются, r7 получает saved r6 | `verify_irq.py:297–306` проверяет sentinels r4–r11, SP и остальные banks; current verifier отвергает mutation |
| Binding mask profiles только `0/0xC0` | Guest restore-helper `AND saved,#C0; ORR control,saved` заменён на `TST saved,#C0; ORRNE control,#C0`: любой nonzero mask превращается в I=F=1; 0/C0 остаются правильными | `verify_irq.py:292` проверяет `0/0x40/0x80/0xC0`. На intentionally narrowed двухmask profiles mutation проходит112 current-attribute cases; full четырёхmask profiles отвергают; unmodified factory/open проходят224 |

Никакие source/build/firmware files для negative controls не изменялись: patches выполнены только через Unicorn guest memory. Историческая недостаточность была установлена исходным read-only inspection; мы **не выдаём специально ослабленные текущие assertion-варианты за побайтовый snapshot старого verifier**. В evidence это явно разделено.

Доказательства и воспроизведение:

```sh
python3 open-firmware/evidence/irq-controller-review/review_extensions.py
python3 open-firmware/evidence/irq-controller-review/review_mask_restore.py
```

Требуется существующий Unicorn package в `/private/tmp/yi-m1-emulation-deps` (scripts используют его явно). На этом macOS Unicorn JIT в sandbox завершался SIGILL132; успешные запуски были локально разрешены вне sandbox. Это свойство запуска JIT, не ошибка эмулируемой прошивки. Scripts не устанавливают packages и не обращаются к камере/сети.

- `verifier_review_extensions.json`: успешная независимая проверка после первых двух fixes на промежуточном verifier hash `30ef69c9325895172c0e3f24bc75c1a0ef580e992c29d05de29e6902cffc9295`; snapshot **после** этих fixes, а не до них.
- `verifier_review_extensions_current.json`: повтор на итоговом verifier hash `986c…6184f`, обе mutations отвергнуты; intentionally weakened callee-saved assertion отдельно демонстрирует blindspot.
- `mask_restore_review.json`: итоговый hash `986c…6184f`, 112 two-mask cases пропускают mutant, full-mask rejects mutant, 224 unmodified factory/open binding cases pass.

### Проверка всех границ unmasked save window

Ранний partial-save test вставлял IRQ только на `shared_save+0x10`. Независимый extension выполнил **12 отдельных checkpoints** `+0x10,+0x14,…,+0x3C`: factory `0x4E3C..0x4E68`, после открытия interrupts `0x4E38` и до выполнения следующего mask `0x4E68`. Таким образом проверены состояния до/после context-token load, выделения stack, user-bank STM, current pointer load, descriptor store, current clear и setup selection-loop registers.

На каждом checkpoint оба guest прошли: return к точному прерванному PC, сохранение transient r0–r12/CPSR/SVC SP/LR, отсутствие duplicate full save при guard=1, затем завершение dispatch и поздний возврат task A с исходными registers/status/stack. Independent extension ARM946 — 12/12 pass; parent включил тот же sweep в основной verifier, финальные ARM946 и ARM926 reports содержат все12 offsets. Эти inserts не проходят автоматически через CPU interrupt line: state synthesizer остаётся явным.

### Итог coverage и оставшиеся границы

Утверждение «реальные ARM instructions entry/wrapper/return и callbacks полностью выполняются в изолированных CPU guests без пропуска функций» подтверждается структурой verifier: code hooks наблюдают/stopping checkpoints/endpoints, machinecode callback публикует next task, factory controller helpers исполняются. Нормализация globals/descriptor offset и внутреннего checkpoint PC явная. MMIO read values supplies synthetic fixture; write log проверяет address/width/value/order и I/F=1 в ACK window. Отдельный IRQ stack high-water metadata учитывает более короткий собственный leaf; это не скрытый failure normalization.

Текущие результаты обоснованы **в заявленном software scope**; новых критических defects reviewed assembly после исправлений verifier не обнаружено. Они не доказывают:

- реальную CPU/controller interrupt delivery, arbitration, reassertion, timing, chip identity или silicon ACK semantics;
- установку vector, controller clock/enable/priority initialization, реальные memory attributes/cache behavior и boot на камере;
- FIQ delivery/task switching, preframed software delivery128..255 (проверена только регистрация), произвольные exception modes и recovery после null handler/current;
- произвольное число вложенных IRQ, всё пространство callback bodies, callback modification saved_status или асинхронную доставку между инструкциями MPU/cache/bootstrap;
- независимость двух CPU-model результатов от общей реализации Unicorn.

Это конкретный прогресс от статического предположения к воспроизводимому instruction-level software contract и проверенной собственной реализации выбранной IRQ подсистемы. Его нельзя расширять до готовой open-source camera firmware или hardware-tested IRQ driver.
