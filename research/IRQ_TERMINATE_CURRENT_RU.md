# Завершение прерванной current-задачи из IRQ: закрытый исследовательский edge

Дата: 17 октября 2026. Factory instructions исполнены в Unicorn2.1.4 на CPU models946/926. IRQ delivery, controller inputs, handler и task state синтетические; камера не использовалась. Свои firmware source/build и MCP target не изменялись.

## Результат и его граница

**Перезапись dormant context подтверждена конкретной CPU-трассой.** Wrapped IRQ handler вызывает factory `0x33E0` с числовым ID прерванной current-задачи A. API возвращает0, удаляет A из ready queue, устанавливает dormant8 и seed PC=A.entry. Затем обычный IRQ-return вызывает shared save `0x4E2C`, который заменяет saved-frame pointer/content A прерванным continuation. State A при этом остаётся8. Последующий factory start312C пишет только r0/r1 и возвращает A в ready queue; dispatcher возобновляет **старый continuation**, а не A.entry.

Но это **не доказанный дефект камеры или поддерживаемого API**. Первичная [официальная спецификация μT-Kernel3, раздел tk_ter_tsk](https://tron-forum.github.io/mtk3_spec_en/utk_os_functions.html) указывает Valid Context: task YES, quasi-task YES, task-independent **NO**. Следовательно, относительно этого опубликованного контракта вызов termination из IRQ является неподдерживаемым использованием. Точная историческая версия/политика vendor RTOS не установлена; выполнение такого вызова реальными camera handlers не найдено. Отсутствие немедленного error return в raw implementation не превращает контекст в поддерживаемый.

## Воспроизведение и provenance

```sh
PYTHONPATH=/private/tmp/yi-m1-emulation-deps \
  python3 open-firmware/evidence/irq-terminate-current/reproduce.py
```

Unicorn JIT выполнялся через разрешённый unsandboxed `exec_command`; sandbox SIGILL не обходился модификациями кода. Скрипт компилирует собственный `handler.S`/`handler.ld` только в audit evidence directory, затем исполняет настоящие factory routines. Тела target functions не заменяются hooks. Hooks поставляют MMIO input, записывают trace и останавливают guest на границе application continuation; аппаратная IRQ delivery не эмулируется автоматически.

Вход `.text`: `derived/factory-sequential/text.decompressed`, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`, 4 445 304 bytes. Sequential decoder hardware equivalence остаётся unverified. VMA `.text` → decoded offset=`VMA−0x2000`.

Доказательства `evidence/irq-terminate-current/`:

- `replay.json`: source/helper/fixture SHA, Unicorn version, build commands, все 10 cases, exact frame words, CPU registers, globals, state/queue snapshots и последовательность writes с VMA.
- `opcodes.json`: source bytes/file offsets для guard, state transitions, dormant seed, IRQ gate, shared save, start writes.
- `handler.S`, `handler.ld`, built handler objects/raw: собственный synthetic callback с прямым BLX33E0; адрес20000800. Target ID и return code передаются через control blockC1800020.
- `external_sources.json`: официальная valid-context table и её ограничения.
- `verification.log`: итог PASS.

Использован read-only `tools/verify_irq.py::Guest`, `verify_dispatch.py` и неизменённый synthetic handler fixture родительской задачи; их hashes сохранены. Нет вызовов камеры, socket или реального interrupt controller.

## Начальные условия

Две реальные по factory lookup formula TCB структуры: A(ID1)=`C15BC324`, B(ID2)=`C15BC398`; stride74. Ready structure=`C15BC214`, current/next=A, priorities A0/B1, bitmap 3, top0. Узлы обеих priority queues корректно linked, mutex/wait lists пусты, klocked=0. A.entry=`20000700`, B.entry=`20000720`.

A stack top=`C1701000`; interrupted SVC SP проверен на глубинах0,100,800hex. Interrupted CPSR=`68000013` (SVC ARM, IRQ/FIQ unmasked). B имеет полностью заданный frame `C1710000` с continuation `20000600`. Synthetic interrupt state задаёт IRQ CPSR/SPSR/LR и запускает actual entry5074, затем actual primary wrapper4ECC и synthetic handler. Внутри callback independent nesting действительно1, mode IRQ.

Мы не прерываем allocator/middleware transient state и не моделируем held mutexes. Поэтому наблюдение локализовано именно к lifecycle/IRQ save interaction, а не к произвольному повреждению object state.

## Ключевая трасса: глубина interrupted stack100hex

| Этап / executing VMA | A.state | A.saved_frame | Saved PC A | Ready bitmap / next |
|---|---:|---:|---:|---|
| Entry33E0 из IRQ, depth1 | 1 | C1700FB4 | исходный poison | 3 / A |
| После terminate, hook3498 | **8** | **C1700FB4** | **20000700, entry** | **2 / B** |
| IRQ-return gate4FA8, depth0 | 8 | C1700FB4 | 20000700 | 2 / B |
| Shared save entry4E2C | 8 | C1700FB4 | 20000700 | 2 / B |
| После saved-SP store4E58, hook4E5C | **8** | **C1700EB4** | **20000500, interrupted PC** | 2 / B |
| После start312C(ID1,new arg) из B | **1** | C1700EB4 | **20000500** | **3 / A** |
| Controlled direct dispatch B→A | 1 | C1700EB4 | CPU PC=**20000500** | current=A |

Ready queue A после termination действительно пуста; state 8 не маскирует всё ещё linked runnable task. Vendor unlink сохраняет stale node links, но head.next у priority0 равен самому head. При startA node корректно вставляется снова. Stack не освобождается, ID не меняется — это termination, не deletion.

На глубине0 seed frame и IRQ-save frame имеют один адресC1700FB4: содержимое перезаписывается. На глубинах100/800 seed остаётся наinitial top−76, но TCB+70 меняется наlower interrupted SP−76, и последующий start использует этот другой frame. Оба механизма дают одинаковый итог. Два emulator CPU models показывают тот же результат, не устанавливая фактическую CPU model камеры.

## Инструкции, которые объясняют результат

1. `33F4/33F8` и`3420/3424`: при positive independent nesting guard пропускает сравнение ID с current. ID1 валиден, state 1 alive, klocked отсутствует. Это объясняет successful return 0 без объявления API-context validity.
2. `348C` (`64ffffeb`, decoded offset`148C`) вызывает cleanup3224; `3494` (`290100eb`, offset1494) вызывает dormant3940. `3944` (`2310c0e5`, offset1944) пишетstate 8; `399C/39A4` создают CPSR13/PCentry, `39A8` (`701080e5`, offset19A8) пишетframepointertop−76.
3. После handler IRQ depth снижается1→0; masks/disabled допускают переключение и currentA!=nextB. `4FE8` (`8fffff1a`, offset2FE8) ветвится в4E2C **без проверки task state byte**.
4. `4E48` (`ff7fcde8`, offset2E48) сохраняет user-bank registers/context_mode. `4E58` (`70d088e5`, offset2E58) пишет interrupted-frame SP вcurrent TCB+70, **также без проверки state 8**. State остаётсяdormant.
5. Start `31CC` (`00a080e5`, offset11CC) и`31D0` (`041080e5`, offset11D0) пишут новыеr0/r1; `31D8` (`f40100eb`, offset11D8) делаетready. PC/CPSR/context_mode заново не seed-ятся.

Следовательно, после startA получены r0=`13579BDF`, r1=exinf`CAFE0000`, остальныеr2..r12 из прерванного выполнения, CPSR=`68000013`, SVC SP=старый interrupted SP, PC=`20000500`. Global context_mode восстанавливается из старого interrupted-frame word30 (`10203040`) вместо initial0. Это конкретный смешанный «новые startup arguments + старый continuation» outcome.

## Controls и покрытие

PASS: 6 основных случаев = CPU946/926 × глубины0/100/800. Для каждого реально выполнены termination, полный IRQ-return, factory start312C и normal dispatcher4E18 до возвращения A на прежнийPC.

Ещё 4 controls = по 2 на CPU:

- IRQ handler завершает **другую B**: result 0, B.state 8 иB.entry seed подтверждены; A.state 1, bitmap 1,nextA, shared save не вызывается, IRQ возвращает A нормально.
- Current A имеет klocked bit1: termination возвращает−41; A/B остаютсяready, bitmap 3,nextA, shared save не вызывается.

Нет общего доказательства для nested IRQ, WAIT/mutex targets, application callsites, hardware delivery или exact historical specification. Synthetic restart сделан после IRQ-return из подготовленного B state; реальные тела A/B не исполнялись. Последний executable step — подтверждение destination/CPU state на entry boundary.

## Вывод для собственного runtime

Этот edge можно убрать из списка неразрешённых механизмов: **raw behavior установлено**, documented permission отдельно ограничена. Собственный task-context termination API должен явно проверять IRQ/task-independent context и возвращать выбранную context error либо принимать отдельный deferred request. Если позже понадобится termination interrupted-current изIRQ, требуется отдельная политика scheduler boundary: не сохранять dying context поверх dormant seed либо завершать reset после ухода с interrupted context, с явными stack/ownership invariants.

Нельзя выдавать запрет или deferred behavior нового runtime за byte-identical vendor behavior. Нельзя также копировать successful raw return 0 как обещание безопасного IRQ termination. Для текущей открытой реализации корректнее ограничить task-lifecycle API поддерживаемым task context и тестировать rejected IRQ request без изменения TCB/queues/frame.
