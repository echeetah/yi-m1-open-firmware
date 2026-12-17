# Контракт direct ARM dispatcher YI M1

Дата: 17 октября 2026. Независимый анализ raw `.text`; camera execution и MCP REA не использовались. Это контракт для проверки собственной ASM, а не готовая реализация dispatcher.

## Вход и точные границы

Источник: `derived/factory-sequential/text.decompressed`, 4 445 304 bytes, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Модель `sequential-zero-ring-v1`, аппаратная эквивалентность не подтверждена. Decoded-file offset = VMA−`0x2000`.

- `0x4DF4`: первый dispatch, без сохранения старой задачи.
- `0x4E18`: normal **direct BL** entry, создаёт полный кадр старой задачи.
- `0x4E2C`: общий участок после уже сформированного 16-byte хвоста; сюда также может перейти interrupt-return gate `0x4FE8`.
- `0x4E60`: выбор runnable задачи / idle loop.
- `0x4EC0`: окончательное exception-return, bytes `0090fde8`.
- `0x4EC4` и `0x4ECC` — **отдельные следующие entries**, не fall-through продолжение завершившегося dispatcher. Их нельзя автоматически включать в copied function.

Normal entry требует ARM execution, привилегированный **SVC mode**, ненулевой current TCB, word-aligned доступный SVC stack минимум 76 bytes и корректные interrupt handlers. При входе в IRQ/FIQ/USR/SYS первые pushes затрагивают другой stack/bank, затем `MSR CPSR_c,#0x13` переключает bank; такого ABI здесь нет. Эти предпосылки не валидируются самой функцией. Incoming CPSR.I/F может быть установлен — например при вызове из critical section.

## Точный 76-byte normal-save frame

Пусть `S` — SVC SP при входе `0x4E18`, `L` — incoming SVC LR (адрес возврата BL), `C` — incoming CPSR, `R12` — рабочий incoming r12, `M` — RAM context_mode, `Usp/Ulr` — user-bank r13/r14. Frame base `F=S−0x4C`:

| Offset | Значение | Первичные инструкции |
|---:|---|---|
| `00..2C` | incoming r0..r11 | `0x4E48`, file+`0x2E48`, `ff7fcde8` STM user-bank |
| `30` | M из RAM `0xC15CB6D8` | `0x4E3C/40` literal/load перед STM |
| `34` | Usp | тот же user-bank STM; это **не** SVC SP |
| `38` | Ulr | тот же STM; это **не** SVC LR |
| `3C` | L | `0x4E28`, file+`0x2E28`, `00402de9` |
| `40` | `C & ~0xC0` | `0x4E1C` MRS; `0x4E20` BIC; `0x4E24` `00102de9` |
| `44` | R12 | `0x4E18`, file+`0x2E18`, `00502de9` PUSH {ip,lr} |
| `48` | L / continuation PC | тот же initial PUSH |

Последовательность размеров: push 8 + push 4 + push 4 + reserve 60 = 76. LR дважды присутствует намеренно: первый служит continuation PC, второй восстанавливается как SVC LR. Original r12 сохранён **до** его использования как CPSR scratch и загрузки context_mode. r0..r11 ещё не изменены в момент STM.

Capstone отображает raw `00c00fe1` как `MRS ip,APSR`. Для данного legacy ARM encoding MRS bit22=0 означает CPSR; это не доказательство чтения только flags. Иначе stores control mode/I/F не соответствовали бы encoding. Сохраняется полный доступный CPSR с очищенными bits6/7. Флаги NZCV сохраняются; `BIC` здесь без S. Normal switch **не обещает сохранение incoming IRQ/FIQ masks**: оба явно сняты в frame+40.

## Restore и банки регистров

`0x4E90` загружает SVC SP из selected TCB+70. `0x4EA0` (`ff7fdde8`) загружает `{r0-r14}^` без PC и без writeback: r0..r11, context_mode через IP, user SP/LR. SVC SP остаётся base F. После LDM стоит `0x4EA4`, bytes `0000a0e1`, MOV r0,r0: legacy ARM documentation отдельно требует промежуточную инструкцию перед последующим чтением banked register после user-bank LDM. Собственная ASM сохраняет NOP; emulator success сам по себе не доказывает допустимость его удаления на hardware. Затем:

```
4ea8: SP_svc = F + 0x3c
4eb0: RAM[0xc15cb6d8] = intermediate IP = frame[0x30]
4eb4: LR_svc = frame[0x3c]; SP_svc += 4
4eb8: IP = frame[0x40]; SP_svc += 4
4ebc: SPSR_svc = IP
4ec0: R12 = frame[0x44]; PC = frame[0x48]; SP_svc += 8;
      CPSR = SPSR_svc through LDM exception return
```

Итог SVC SP=`F+76`; final r12 берётся с+44, context_mode остаётся отдельным global. Старый SPSR_svc не сохранён и перезаписан. Первоначальный create-context заполняет только 5 слов; normal-save, напротив, определяет все 19. Неизвестные initial registers нельзя задним числом объявить инициализированными.

При восстановлении observed task CPSR `0x13/0x33` active bank — SVC, ARM/Thumb определяется T bit. Слова+34/+38 сохраняют user bank, но не задают active SVC stack/LR. При иллюстративном return в USR/SYS active SP/LR были бы user words; поддержка таких vendor tasks не установлена. При return в FIQ active r8..r14 взялись бы из **старого FIQ bank**, который этот путь не сохраняет и не восстанавливает. Поэтому frame не является полным контекстом FIQ-задачи. IRQ/ABT/UND SP/LR и SPSR, FIQ r8..r14/SPSR в непрерываемом SVC direct path не изменяются; фактические exceptions имеют собственные paths вне этой модели.

Banked transfer / exception-return различаются по наличию PC в register list. Первичная документация ARM поясняет [user-bank STM/LDM и CPSR restore при LDM с PC](https://documentation-service.arm.com/static/5ed11a2dca06a95ce53f8f99) (§4.8.4, печатные pp51–52), отдельно [SVC/FIQ mode values](https://arm-software.github.io/CMSIS_5/Core_A/html/group__CMSIS__CPSR__M.html). ARM7DI document здесь объясняет legacy ARM-механизм, а не устанавливает модель CPU камеры.

## Global writes и interrupt phases

Имена ниже аналитические; literal addresses и stores проверены напрямую:

| Slot | Адрес | Изменения |
|---|---:|---|
| dispatch_disabled | `C15BC20C` | 1 в `4E00` (first) / `4E34` (normal); 0 в `4E9C` после выбора |
| current_task | `C15BC210` | NULL в `4E0C` (first) / `4E5C` (normal); selected TCB в `4E8C` |
| scheduled_task | `C15BC200` | читается `4E6C`; dispatcher не пишет |
| context_mode | `C15CB6D8` | читается `4E40`; восстанавливается `4EB0` |
| idle gate / disable candidate | `C1557B44` | читается `4E78`, hook вызывается только при0 |
| old TCB saved SP | current TCB+`70` | `4E58`: F, до current=NULL |

Первый dispatch загружает SP=`C15CB2D8` из literal50D4 (`d8b25cc1`), пишет disabled1/currentNULL, устанавливает CPSR control13 и входит в selector. Это также предполагает уже SVC-mode, иначе initial SP относится к другому bank. Начальный scratch SP не является stack top выбранной задачи.

Normal save устанавливает disabled1 **до** разрешения IRQ/FIQ через CPSR_c13 (`4E38`). Во время user-bank save interrupts могут быть разрешены; запрет rescheduling обеспечивается согласованностью внешнего interrupt-return пути с disabled1. Собственный ASM/verifier должен различать CPU interrupt masks и software dispatch-disable, не сводить их к одному bool.

Selector ставит CPSR_c=`D3` (`4E68`: SVC ARM, I/F masked), читает scheduled pointer. При ненулевом pointer пишет current, загружает selected stack, снимает software-disabled и выполняет restore, всё ещё под hardware masks до exception return. CPSR_c записи меняют control byte, не являются очисткой NZCV.

## Idle — подтверждённый stub и повторные проверки

При scheduled=NULL читается idle gate. При 0 `0x4E80` вызывает `0x2370`; по этому адресу **`1eff2fe1`, BX LR**, без MMIO/WFI/WFE. После возврата, либо при nonzero gate, `4E84` ставит CPSR_c13, а `4E88` возвращает к masked selector4E68. Это busy retry loop с interrupt-enabled window. Idle gate не влияет на выбор ненулевого scheduled task.

Нельзя обещать низкое энергопотребление по имени hook. Если scheduled останетсяNULL, loop не завершится. Future callback должен сохранить live r4/r5/r6 по своему ABI. При incoming S%8=0 normal frame F%8=4 и stock BL hook идёт с4-byte, а не8-byte stack alignment; factory stub это допускает. Для нового C callback AAPCS8 alignment нужно решить явно, не изменяя сохранённый task frame незаметно.

## Gating находится вне direct entry

`0x4E18` не проверяет same task, independent nesting, disabled или saved I/F. В просмотренном critical-exit caller `0x2FA4..0x2FDC` вызов разрешён при:

```
(old_cpsr & 0xc0) == 0
&& current != scheduled
&& signed(independent_nest) <= 0
&& dispatch_disabled == 0
```

Значение nesting читается из`C14DE434`; допускаемый negative case следует из signed LE инструкций, не из предположения нормального состояния counter. Здесь рассмотрен **один** конкретный caller, без заявления покрытия всех kernel API.

Interrupt-return gate `0x4FA8..0x4FE8` отдельно требует nesting==0, disabled==0, saved CPSR.I/F==0, current!=scheduled. Он переходит в **4E2C**, поскольку хвост frame уже сформирован exception path. Его нельзя заменить BL4E18 без дублирования хвоста. Формирование этого exception-tail/FIQ normalization до 4FA8 требует отдельного аудита; текущий contract описывает только проверенный gate и shared continuation.

## Независимая модель для verifier

```sh
python3 open-firmware/evidence/dispatcher-audit/reproduce.py
```

PASS: 107 instructions, 11 PC-relative literals, 37 mathematical frame/bank vectors, 72 gating combinations. `disassembly.txt` и `instructions.json` сохраняют offsets/raw bytes/decoded instructions/literals. `contract.json` сохраняет SHA, field map, globals, boundary assertions. `model_vectors.json` содержит полный input→76-byte-frame→restored-state для 32 normal случаев (NZCV, все I/F mask combinations, SP%8=0/4), 5 return-bank cases и 72 external-gate cases.

Модель математическая и независима от новой ASM: она не исполняет firmware и не считается emulator proof. Root verifier может сравнивать с ней свою ASM и stock raw execution. В частности обязательны: исходный r12 не теряется; оба L slots совпадают; context_mode сохраняется отдельно; CPSR I/F очищаются при normal-save; SVC SP возвращается к S; FIQ bank sentinel не меняется; initial-frame неизвестные слова не изобретаются; wrong-mode direct entry и NULL current не выдаются за поддержанные условия.

Остаются вне доказанного контракта аппаратная interrupt transparency, exception-entry/return целиком, memory faults, executable mappings и реальные IRQ/timer. Наличие математической модели не закрывает эти зависимости открытой прошивки.

## Read-only review собственной реализации

На момент этой проверки прочитаны `firmware/src/dispatch.S`, `dispatch_state.c`, `include/m1_dispatch.h` и `tools/verify_dispatch.py`; SHA review inputs сохранены в `evidence/dispatcher-audit/implementation_review.json`. Функциональных расхождений ASM с восстановленным direct SVC контрактом не выявлено. Own globals, descriptor saved_frame+0 против vendor+70, incoming first-dispatch stack argument являются явно объявленными отличиями ABI.

Ограниченные пробелы verifier на момент review: descriptor bytes вне saved_frame не сравнивались, target-frame body не проверялся на отсутствие writes после restore, normal incoming SP всегда был кратен 8, initial current=NULL не задавался отдельным first-case. Это потенциальные слепые зоны тестов, а не обнаруженные баги ASM. Родительской задаче переданы предложения усилить эти проверки. IRQ publication честно помечена synthetic; B→A resume означает повторное исполнение dispatcher с подготовленным task state, без исполнения реального приложения B. Сопоставление на моделях 946/926 не устанавливает конкретную CPU model камеры.

После review родительская задача сообщила об усилении descriptor canaries и добавлении target-frame immutability, SP%8=4 и first-current=NULL cases. Эти изменения не входят в зафиксированный SHA review snapshot; их итоговые execution reports следует читать отдельно. Исторические замечания выше не являются заявлением, что перечисленные пробелы сохраняются в последнем verifier.
