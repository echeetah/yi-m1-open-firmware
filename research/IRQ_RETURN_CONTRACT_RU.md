# IRQ return и отложенный dispatch: проверенный статический контракт

Проверены corrected `.text` и несжатый vector заводского контейнера. IRQ-путь сохраняет контекст иначе, чем обычный `BL 0x4E18`: он переносит exception-frame с IRQ-стека на SVC-стек и при необходимости входит **сразу в `0x4E2C`**. Имеющийся host-тест очереди/seed-frame и даже успешный обычный dispatcher не проверяют этот перенос, вложенность или ABI primary IRQ-handler.

Область: `0x4ECC–0x4FF8`, `0x5074–0x50D0`, связь с `0x4DF4–0x4EC0`; регистрация и tick проверены только для контекста. Ничего не исполнялось на камере, настройки и прошивки не менялись. Бounded Python instruction model ниже — дополнительная проверка нашей трактовки selected ARM instructions, **не независимый CPU emulator, не аппаратный эксперимент и не доказательство decoder/hardware equivalence**.

## Первичные данные и воспроизведение

- Factory container `agent-tasks/work/unpack_original/firmware.bin`: SHA256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`.
- `.text` `open-firmware/derived/factory-sequential/text.decompressed`, VMA `0x2000`, length `4445304`, SHA256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Это exact-length sequential LZSS software model; аппаратная идентичность не утверждается.
- IRQ-vector взят непосредственно из `.vector` контейнера, не из старого повреждённого dump. `0x18: 18f09fe5 LDR pc,[pc,#0x18]`, literal `0x38=0x5074`.
- Точные bytes/instructions/literals: `../evidence/irq-return-audit/disassembly.json` и `disassembly.txt`. Поддерживающий exporter использует identity guard существующего `tools/trace_interrupts.py`.

Из корня workspace:

```sh
python3 open-firmware/evidence/irq-return-audit/export_disassembly.py
python3 open-firmware/evidence/irq-return-audit/instruction_model.py
```

`instruction_model.py` проверил **1280** комбинаций incoming mode (`IRQ/SVC/ABT/UND/SYS`), depth/guard (`-1/0/1/2`), saved I/F (`0/0x40/0x80/0xC0`), same/different ready task, ARM/Thumb saved status. Он проверяет decision, четыре слова SVC-frame, прямой exception-return, сохранение r0–r11, restored r12, SVC SP/LR. Отдельная полная трасса wrapper использует намеренно clobbering ABI-stub callback и проверяет r0–r12, восстановление IRQ SP, баланс depth, `r0=index`, `r1=&saved_status`. Результаты: `model_results.json`, `irq_normal_return_trace.json`, `wrapper_trace.json`. FIQ counterexample описан ниже. Flags C/V, concurrency, реальное exception delivery, MMIO и callback body модель не покрывает; используемые branches требуют только Z.

## Entry, два ABI handler и четыре слова исходного IRQ-frame

Пусть `Q` — IRQ SP при входе `0x5074`.

| Anchor | Действие | Следствие |
|---|---|---|
| `0x5074 SUB lr,lr,#4` | Вычисляет interrupted PC | Это PC exception-return, не адрес возврата из обычной функции |
| `0x5078..0x5088` | Push PC, interrupted r12, SPSR_irq, interrupted r3 | После временных pushes/pops остаётся SP_irq=`Q-16` |
| `0x508C..0x50A0` | Сохраняет r0–r2 на время controller index read/ack, затем восстанавливает | Это **не** save r0–r2 на время raw handler |
| `0x50A4..0x50A8` | Index `0x1F` пропускается | Даже установленный primary callback этого slot не вызывается данным entry |
| `0x50AC..0x50C4` | primary address=`0xC15CB6E4+4*index`, load handler, LR=`0x50C8`, BX handler | Проверяется literal table-base, **не значение handler**; null slot не защищён |

Перед primary handler `[Q-16]=original_r3`, `[Q-12]=SPSR_irq`, `[Q-8]=original_r12`, `[Q-4]=interrupted_PC`.

Регистрация `0x51C8`: attr bit0=1 устанавливает secondary callback в `0xC15CB2D8[index]`, primary=`0x4ECC` для index<128 или `0x4EC4` для index>=128 (`0x5204..0x5224`). Attr0 записывает callback прямо в primary. Hardware controller API читает index с mask `0x7F`; достижимость индексов>=128 через другие механизмы здесь не установлена.

**Raw primary ABI:** после `BX 0x50C4` entry больше не восстанавливает r0–r2. Raw handler должен сам сохранить r0–r2 и r4–r11, восстановить свой SP и вернуть управление через LR=`0x50C8`; r3/r12 восстанавливаются outer-frame. Кроме того, entry не увеличивает `0xC14DE434`: raw handler, вызывающий scheduler-visible APIs, должен обеспечить корректный depth/guard сам. Обычная C-функция с разрешённым clobber r0–r2 недостаточна.

**Wrapped secondary ABI:** `0x4ECC` сохраняет r0–r2, outer-frame сохраняет r3/r12; callback обязан сохранить r4–r11 и вернуть SP/mode, может clobber r0–r3/r12/LR. `0x4EE4..0x4EEC` вычисляет `r0=(ip-primary_base)/4`, `r1=SP_before_switch+0x10`; для настоящего IRQ это `index` и `Q-12`, указатель на outer saved SPSR. `0x4EF4` устанавливает control CPSR=`0xD2` (ARM IRQ, I=F=1), а `0x4F04..0x4F0C` увеличивает depth до callback. `0x4F24..0x4F3C` возвращает исходный mode с I/F принудительно masked и уменьшает depth. `0x4F40` восстанавливает r0–r2.

При Q%8=0 secondary callback получает SP_irq=`Q-40`, то есть 8-byte alignment. До callback entry read/ack использует до 32 bytes IRQ-stack. На SVC перенос/возврат требуется ещё до 20 bytes; полный saved task frame занимает 76 bytes SVC-stack. Это границы reviewed assembly без stack usage callback/его callees, не рекомендуемый размер stack.

## Зачем SWP и почему wrapper не возвращает в 0x50C8

В IRQ-mode wrapper `0x4ECC..0x4ED4` помещает в LR **текущий mode `0x12`**, заменяя обычный continuation `0x50C8`. Saved `{r2,lr}` возвращается как `{r2,r3}` (`0x4EF8`, `0x4F24`). `0x4F44 SWP r3,r3,[sp]` восстанавливает interrupted r3 и меняет верхнее слово IRQ-frame на mode-token `0x12`.

Таким образом wrapper приходит в `0x4F4C` с IRQ-frame `[mode_token, saved_CPSR, original_r12, interrupted_PC]`. `0x4F84` отбрасывает token. Common helper завершает IRQ напрямую к interrupted PC через `0x4FF8` либо через saved-task restore. **Путь wrapper → `0x50C8` не является обычным успешным возвратом.**

`0x50C8..0x50D0` обслуживает skipped/raw handler: загружает interrupted PC из `[sp+0xC]`, `SWP r3,lr,[sp]` восстанавливает original r3 и кладёт PC вместо него. Получается `[PC, saved_CPSR, original_r12, PC]`; первый PC также отбрасывается common helper. Оба пути имеют одинаковые последние три слова и сохраняют r3, но разное первое слово и ABI.

## Banked mode перенос и SVC-frame

`0x4F4C MRS ip,CPSR` фиксирует **текущий режим выполнения helper**, не режим interrupted task из SPSR. `0x4F50..0x4F58` разделяет SVC/non-SVC.

| Incoming execution mode | Reviewed path | Предусловие и результат |
|---|---|---|
| IRQ (`0x12`), обычный аппаратный путь | `0x4F5C..0x4FA0` | Четыре слова source frame на IRQ stack; переносит последние три на SVC stack; исходный LR_svc сохраняется отдельно |
| SVC (`0x13`) | `0x4FA4 → 0x4FA8` | Кадр `[LR_svc,saved_CPSR,restore_r12,PC]` **уже должен быть на текущем SVC stack**, перенос не выполняется |
| ABT/UND/SYS | Тот же non-SVC код | Byte-level path и bounded model соответствуют transfer при заранее сформированном 4-word frame; фактическая доставка этих режимов в этот helper не доказана |
| FIQ (`0x11`) | Есть `CMP #0x11` и `STRNE` | Это не доказательство рабочего FIQ return. См. ограничение ниже |

Для non-FIQ IRQ-mode:

1. `0x4F5C MSR CPSR_fc,#0xD3` переключает banked SP/LR на SVC. Изменения flags здесь не теряют interrupted flags: они находятся в saved CPSR на source stack.
2. `0x4F60 PUSH {r4,r5,r6}` выделяет 12 bytes под status/r12/PC; значения r4–r6 в CPU не меняются. `0x4F64 PUSH {lr}` сохраняет **исходный banked LR_svc**, не mode-token LR_irq. `0x4F68 PUSH {r2}` временно защищает shared r2; `0x4F6C` адресует будущий 16-byte frame.
3. `0x4F70` возвращает source mode из сохранённого CPSR в shared r12; `0x4F74..0x4F80` устанавливает I/F=1 и T=0, сохраняет Z от `CMP lr,#0x11` для conditional store.
4. `0x4F84..0x4F94` потребляет все четыре source words: token → discard, saved CPSR → SVC-frame+4, original r12 → +8 (`STRNE`), PC → +12.
5. `0x4F98..0x4F9C` возвращает SVC и original r2. IRQ SP снова Q. При входе в `0x4FA8` SVC SP=SVC_SP_before_IRQ−16.

Полученный кадр:

| SVC SP + | Слово | Источник |
|---:|---|---|
| `0` | original LR_svc | Banked LR при `0x4F64` |
| `4` | saved interrupted CPSR | Source frame, `0x4F88` |
| `8` | original non-FIQ r12 | Source frame, `0x4F90` |
| `12` | interrupted PC | Source frame, `0x4F94` |

## Точная таблица решения об отложенном dispatch

RAM depth=`[0xC14DE434]`; guard=`[0xC15BC20C]`; current=`[0xC15BC210]`; ready=`[0xC15BC200]`.

| Порядок | Instruction anchors | Условие | Путь |
|---:|---|---|---|
| 1 | `0x4FA8..0x4FB4` | depth != 0 | return `0x4FEC` |
| 2 | `0x4FB8..0x4FC4` | guard != 0 | return `0x4FEC` |
| 3 | `0x4FC8..0x4FD0` | saved interrupted CPSR & `0xC0` != 0 | return `0x4FEC` |
| 4 | `0x4FD4..0x4FE8` | current == ready | return `0x4FEC` |
| 5 | `0x4FE8 BNE 0x4E2C` | Все четыре разрешающих условия соблюдены | Save current frame и dispatch |

Это сравнения **на точный ноль**, включая depth/guard. Отрицательное `0xFFFFFFFF` также запрещает IRQ-return dispatch. В некоторых normal APIs, например tick `0x4274..0x4284`, используются signed `LE` checks; нельзя механически переносить их в IRQ helper или считать отрицательный повреждённый depth «неактивным».

`0x4FEC..0x4FF8`: поп LR_svc; поп status; `MSR SPSR_fsxc,status`; `LDM sp!,{r12,pc}^`. Здесь восстанавливается полный saved status, включая T и flags, и происходит exception return. Простое `BX lr` или `POP pc` не эквивалентно. PC не извлекается из служебного BL LR helper.

Новая ready task не обязана означать немедленный switch: достаточно saved F=1 даже при I=0, чтобы отложить dispatch. Отложенность выводится из RAM и последующих точек проверки; отдельного pending-dispatch flag здесь нет.

## Отличие от normal dispatcher и жизненно важные инварианты

Обычный `BL 0x4E18` выполняет `PUSH {r12,lr}`, читает CPSR, **сбрасывает I/F в saved CPSR** (`0x4E20`) и кладёт saved status/LR, получая 16-byte кадр `[svc_lr,saved_CPSR,restore_r12,return_PC]`. Для normal BL оба LR-слова исходно равны continuation. IRQ-path уже имеет корректный frame и входит в `0x4E2C`; вход через `0x4E18` добавил бы лишние слова и неверный PC/status.

Общий `0x4E2C..0x4E5C`:

- Ставит guard=1 **до** `MSR CPSR_c,#0x13` (`0x4E34..0x4E38`), которое открывает IRQ/FIQ на время сохранения. IRQ в этом окне должен вернуть прерванный dispatcher; guard подавляет повторное переключение.
- Берёт runtime context token из `[0xC15CB6D8]`, выделяет ещё `0x3C` bytes и сохраняет user-bank r0–r14 через `STM ... ^` (`0x4E3C..0x4E48`). Итоговый 76-byte layout совпадает с `m1_context.h`: +0x30 context token, +0x34/+0x38 user SP/LR, +0x3C svc LR, +0x40 CPSR, +0x44 restore r12, +0x48 PC.
- Без проверки current!=NULL записывает frame SP в `[current+0x70]` (`0x4E54..0x4E58`). Поэтому переход к save допустим **только при валидном current TCB**. `current=0,ready!=0,depth=guard=0,saved I/F=0` удовлетворяет IRQ-return conditions, но нарушает этот инвариант и привёл бы к store по `0x70`. Bootstrap/guard должны исключать состояние; это опасный интеграционный случай, не доказанный заводской crash.
- `ready=0,current!=0` допускает сохранение current и idle loop `0x4E68..0x4E88`; это отдельный нормальный сценарий.
- Restore `0x4E8C..0x4EC0` выбирает ready TCB, меняет SP, сбрасывает guard, восстанавливает user-bank registers, context token, svc LR, SPSR, затем exception-return. 76-byte кадр даёт SP%8=4 при исходном SP%8=0; stock idle callback `0x2370` — `BX lr`. Добавление C-вызова в этот участок требует отдельного alignment contract.

## Вложенность и FIQ: что можно и нельзя обещать

Wrapper принудительно запрещает IRQ/FIQ перед callback, поэтому **автоматическое вложение** не следует из этого кода. Callback может отдельно открыть interrupts; это требует проверки его тела. Если вложенный IRQ всё же происходит при outer wrapped callback, depth становится 2 и после inner callback снова 1; `0x4FB4` не даёт переключить task до выхода outer. Inner original SPSR/PC сохранены на IRQ stack до повторного использования SPSR_irq/LR_irq; перенос на SVC stack завершает inner return обратно в IRQ-mode, сохраняя outer-frame. При окончательном depth=0 decision повторяется по outer saved status.

Однако depth не является самостоятельной защитой произвольного raw callback: raw entry не делает increment. Callback должен вернуть в ожидаемом IRQ mode, с корректным SP и balanced depth; произвольный mode switch/longjmp/exception unwind нарушает контракт. После secondary callback wrapper восстанавливает control из сохранённого CPSR, но инструкции `0x4F20` сначала читают **текущий** stack: возврат из callback в неправильном mode уже слишком поздно исправлять.

FIQ-vector raw `0x1C` имеет target `0x22DC`; там `B 0x22DC`. В reviewed factory entry **нет рабочего FIQ dispatcher**. В helper имеется `CMP lr,#0x11` / `STRNE ip,[r2,#8]` (`0x4F7C`,`0x4F90`), но непосредственный вход helper из произвольного FIQ режима не является доказанно допустимым: captured CPSR находится в banked r12_fiq, после `0x4F5C` виден другой r12; `0x4F70 MSR CPSR_fc,ip` уже читает shared r12. Bounded model с различными bank values даёт invalid mode at `0x4F70`; файл `fiq_entry_counterexample.json`. Это **контрпример универсальности caller contract**, не утверждение достижимой заводской неисправности. Отдельно IRQ, прервавший FIQ, выполняет helper в IRQ-mode; его нельзя смешивать с direct FIQ helper entry. Полную поддержку такого случая, r8–r12 банков и real FIQ delivery имеющиеся проверки не устанавливают.

## Что должны дополнительно проверить будущие open IRQ tests

1. IRQ без preemption: r0–r12, shared/user и IRQ/SVC SP/LR, исходные flags/T/I/F, PC после exception return; sentinel values должны различаться между banks.
2. IRQ c preemption: вход **на 0x4E2C**, полный 76-byte save, другой ready TCB, возврат позднее к interrupted PC; ready=NULL idle отдельно.
3. Все четыре gates, включая F-only, negative depth/guard, current==ready, bootstrap current=NULL/guard=1. Запрет save с null current — явный invariant.
4. IRQ внутри normal dispatcher после guard=1 и до mask at 0x4E68; IRQ после guard clear в restore с I/F ещё masked. Проверять отсутствие второго save и повреждения partial frame.
5. Nested IRQ при явном enable внутри wrapped callback: depth 1→2→1→0, два разных SPSR/PC, непреждевременный task switch, stack high-water.
6. Wrapped vs raw handler: намеренный clobber r0–r3/r12; raw обычный C callback должен быть отрицательным ABI-тестом, wrapper — положительным. Null primary slot и reserved index0x1F отдельно.
7. SVC direct-return helper требует собственного правильного frame; 0x4EC4/indices>=128 и direct FIQ helper entry не считать validated hardware paths.
8. Thumb interrupted task и full exception-return semantics отдельно от обычного BX/return; независимый ARMv5-capable emulator или hardware trace нужны для подтверждения CPU semantics/concurrency beyond this bounded model.

Вывод: статический IRQ ABI и deferred-dispatch decision достаточно конкретны для проектирования open IRQ implementation и тестов. Полная корректность реального exception delivery, FIQ, nested execution и аппаратной доставки/ack IRQ ещё не доказана. Обычный рабочий dispatcher не закрывает эти требования.
