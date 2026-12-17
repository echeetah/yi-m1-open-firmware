# IPC и программные таймеры: реализация, исполнение и пределы

17 октября 2026. Работа выполнена офлайн. Камера недоступна; камера, SD, настройки и Flash не записывались. Предыдущий этап: [task runtime и heap](TASK_RUNTIME_IMPLEMENTATION_RU.md).

**Реализованы собственные семафоры, флаги событий, почтовые ящики, блокировка/пробуждение задач, конечные таймауты, задержки и очередь программных таймеров. Собственные ARM- и Thumb-C задачи действительно блокируются и продолжают выполнение после сигнала, сообщения или timer IRQ. Это подтверждённое продвижение к открытой RTOS, но ещё не полная прошивка камеры.**

## Что проверено

| Проверка | Фактический результат | Доказательство |
|---|---|---|
| IPC в штатных инструкциях | 46 сценариев на ARM946 + 46 на ARM926, без подмены функций | [Factory IPC contract](IPC_FACTORY_CONTRACT_RU.md), [946](../evidence/ipc-timers/factory-ipc/arm946.json), [926](../evidence/ipc-timers/factory-ipc/arm926.json) |
| Таймеры в штатных инструкциях | 44 сценария на каждом CPU, 88 всего | [Timer contract](IPC_TIMER_FACTORY_TIMER_RU.md), [946](../evidence/ipc-timers/factory-timers/arm946.json), [926](../evidence/ipc-timers/factory-timers/arm926.json) |
| Собственный ARM timer против factory | 26 сравнительных трасс на каждом CPU, 52 всего | [946](../evidence/ipc-timers/own-timers/arm946.json), [926](../evidence/ipc-timers/own-timers/arm926.json), [сборка и хеши](../evidence/ipc-timers/own-timers/manifest.json) |
| Собственные C-задачи с IPC и IRQ | Одна программа на каждом CPU; в каждой 9 блокировок, 8 пробуждений, 7 синтетических IRQ | [946](../evidence/ipc-timers/final-ipc-checked-arm946.json), [926](../evidence/ipc-timers/final-ipc-checked-arm926.json) |
| Независимые host проверки | 8095 IPC assertions, включая 1920 flag truth-table cases; 12 000 timer oracle operations; ASan/UBSan PASS | [IPC](../evidence/ipc-timers/review/ipc_host.c.json), [timer](../evidence/ipc-timers/review/timer_host.c.json), [команды и исходные SHA](../evidence/ipc-timers/review/sanitizer-provenance.json) |
| Отрицательные контроли | Пять намеренно испорченных source copies отвергнуты; дополнительный guest STR после free обнаружен | [host controls](../evidence/ipc-timers/review/mutation-controls.json), [guest control](../evidence/ipc-timers/review/guest_uaf_negative_control.json), [review](IPC_TIMER_REVIEW_RU.md) |
| Прежние проверки на новой сборке | IRQ440, registration448, dispatch48, CP15 36, frame16; четыре прежние task C-программы; 53 unit/integration tests | `evidence/ipc-timers/final-*.json`, [unit log](../evidence/ipc-timers/all-tests-candidate.txt) |

Эти числа обозначают разные наборы и разные уровни проверки. Assertions не являются тысячами независимых программ. Два CPU профиля одного Unicorn2.1.4 не являются двумя независимыми эмуляторами. В factory IPC тестах реально выполнены внутренние wait/ready/timer helpers, но полный factory switch/resume C-задачи не заявляется. Полное блокирование и resume исполняются отдельно в собственной реализации.

## Подтверждённые данные прошивки

Исходный контейнер 3.2-int: SHA-256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`. Factory CPU proofs используют выбранную модель `sequential-zero-ring-v1`, `.text` VMA0x2000, SHA `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Её аппаратная эквивалентность распаковке камеры всё ещё не установлена. Ошибки прежнего JS decoder нельзя переносить в новый анализ.

Независимые исследования установили следующие anchors:

- Semaphore signal `0x198D64`, wait `0x198EEC`, removal/timeout release hook `0x198EE4→0x198E70`.
- Event flag set `0x19580C`, keep-mask clear `0x195928`, wait `0x1959D4`.
- Mailbox send `0x199894`, receive `0x1999C4`.
- Общий wait enqueue `0x3F54`, state transition `0x3E1C`, success release `0x3CF0`, error release `0x3D54`, timeout callback `0x3DCC`, object delete release `0x3ECC`.
- Timer sorted insertion `0x40FC`, signed relative insertion `0x4148`, unsigned variant `0x4188`, absolute64 `0x41B4`, tick/expiry `0x41C8`, callback wrapper `0x4DB8`.

Root отдельно проанализировал signal/wait/set/send/tick через действующий MCP REA/Ghidra. Полные Evidence с pseudocode, assembly, CFG и ограничениями сохранены в [индексе REA](../evidence/ipc-timers/rea/index.json). Например semaphore signal — `ev_1a021ca104b8ef80ddc11c5bffe59b75234e6efdc045db033868e97aff37509f`, tick — `ev_ec8970285e1d3b06be0b59e05c4d874a44004b03023481ac74b32b7651705599`. REA здесь даёт статические наблюдения; исполнение подтверждается отдельными CPU traces.

У Ghidra tick dossier есть terminal-flow limitation на `0x4290→0x5394`. Поэтому модель fallthrough decompiler не считается доказательством завершения процедуры; raw-instruction execution проверяется отдельно. Generic ARM language Ghidra не определяет реальную модель процессора. После анализа native target закрыт.

## Реализация и собственные решения

Новые исходники:

- [`m1_timer.h`](../firmware/include/m1_timer.h), [`timer.c`](../firmware/src/timer.c): intrusive sorted event queue с 64-битным временем, stable FIFO для одинакового срока, insert/cancel/tick, callback после unlink.
- [`m1_ipc.h`](../firmware/include/m1_ipc.h), [`ipc.c`](../firmware/src/ipc.c): wait slots, семафоры, flags, intrusive mailbox, timeout/delete/termination cleanup.
- [`ipc_runtime.c`](../firmware/src/ipc_runtime.c), [`m1_runtime_internal.h`](../firmware/include/m1_runtime_internal.h): настоящие blocking/resume wrappers и публикация wakeups для scheduler/IRQ.
- [`task_core.c`](../firmware/src/task_core.c): READY→WAIT и WAIT→READY без пересоздания сохранённого continuation; termination WAIT через зарегистрированный cancellation hook.

Код независимый, с собственными структурами/ABI и MIT headers. Vendor byte arrays, закрытые syscalls и исходники upstream RTOS не включались. Сопоставление с pinned официальными источниками используется как дополнительное подтверждение механизмов; exact fork/version/config заводского ядра неизвестны.

Объекты IPC и массив wait slots предоставляет caller. Нет скрытой allocation/free объектов; numeric object-ID tables в этом API не реализованы. Slots, objects, message/output storage должны быть живыми, доступными и непересекающимися с несовместимыми структурами; init требует fresh storage. Это предусловия, а не доказанная проверка произвольных C pointers/mappings. Реализация single-core, privileged SVC, caller сериализует core API; runtime wrappers исключают IRQ/FIQ.

Blocking wrapper требует current task, ARM SVC interworking, depth0, guard0 и исходные I/F=0. Вызовы из Thumb C проходят ARM interworking. Из IRQ можно публиковать signal/set/send/tick; обычный dispatcher внутри IRQ callback не вызывается, переключение происходит на IRQ return. Попытка блокирования из IRQ возвращает BAD_CONTEXT. Это собственный ограниченный API, не binary-compatible vendor syscall layer.

## Семафоры

Поддержаны count/max, получение нескольких единиц, FIFO или task-priority wait queue и count-bypass bit2. Signal проверяет overflow **до** выдачи ресурсов. Без bypass неподходящий head останавливает выдачу; с bypass можно обслужить следующих. При task-priority ordering новый caller со строго более высоким приоритетом, чем queued head, может получить ресурс немедленно; равный остаётся за head.

Ключевой cleanup contract: timeout/termination первого waiter может разблокировать следующего за счёт уже накопленного count. Поэтому unlink сопровождается rescan в режиме без bypass. При delete объекта все ожидающие получают DELETED−51; выдача ресурсов во время удаления подавлена. Первоначальный собственный код не выполнял rescan; подтверждённые factory traces и независимый reviewer обнаружили это, исправленный сценарий проверен host и ARM C-program.

Обычное пробуждение не меняет frame/entry/argument задачи: она возвращается из того же wait call с result0. Timeout возвращает−50, object deletion−51. Termination отменяет timer и object membership и переводит задачу dormant; её старый wait call не возвращается. WAIT без зарегистрированного поддержанного hook, WAIT_SUSPEND и mutex/kernel-lock cleanup остаются явно неподдержанными.

## Флаги и почтовые ящики

Flags поддерживают AND/OR, single/multiwait, priority/FIFO, clear-all0x10 и clear-requested-bits0x20. Успешному waiter возвращается полный pattern **до** очистки. Если оба clear bits заданы, итог0. Explicit clear применяет keep-mask: `pattern &= mask`. Очистка первым waiter влияет на возможность пробуждения следующих. Без multiwait второй wait отвергается до проверки pattern.

Mailbox передаёт исходный message pointer, не копирует payload. Receiver queue может быть priority/FIFO; message queue отдельно — FIFO или ascending positive signed priority с FIFO для равных. При ожидающем receiver выполняется direct handoff, снимается его timeout и возвращается success. При object delete queued message links/own membership очищаются; caller storage не освобождается.

Поле message.owner защищает от повторной постановки **queued** message. После dequeue/direct handoff исключительное владение передано receiver; alias tracking доставленных сообщений отсутствует. Sender обязан не менять/переотправлять message до законного возврата ownership. Это явное предусловие. Такая queue-membership защита и очистка own links — собственное усиление, не заявленная factory гарантия.

## Программное время и callback

Relative timeout−1 означает бесконечное ожидание без queued event. IPC timeout0 означает poll; положительный timeoutN истекает при `now+N+1`. Отдельный delay0 блокирует на один tick. Tick увеличивает now64 на1 и обрабатывает due nodes; равные deadlines исполняются FIFO. Собственная реализация очищает owner/links до callback, поэтому callback может отменить соседа или снова поставить свой event.

Относительные значения ниже−1 отвергаются собственным API; raw factory helper их технически принимает. Absolute deadline разрешён только в определённом half-range окне now..now+INT64_MAX. Во время callback нельзя поставить event на текущий tick; recursive tick отвергается. Это собственные ограничения для устранения неоднозначного wrap ordering/неограниченного same-tick callback loop. Вместимость очереди — 1024 события; это собственный предел, не восстановленная factory конфигурация.

Периодическая работа показана настоящим C callback, который трижды перевставляет event с after0 на ticks1,2,3. Это primitive для периодических callbacks, а не восстановленная полная таблица vendor alarm/cyclic syscalls. Callback выполняется под сериализацией, не должен блокироваться или планировать задачи напрямую.

Ранее установленный аппаратный setup рекламирует источник12 000 000 и программирует12000, что поддерживает **намерение номинального 1ms tick**. Текущий этап проверяет именно software ticks, не измеренные миллисекунды. Timer clock, reload semantics, controller delivery и полный timer MMIO driver требуют отдельной аппаратной проверки; [IRQ_TIMER_CONTRACT.md](IRQ_TIMER_CONTRACT.md) сохраняет адреса и последовательности без обещания silicon behavior.

## Исполняемая программа и отрицательные контроли

[`ipc_harness.c`](../tests/ipc_harness.c), [`ipc_harness_thumb.c`](../tests/ipc_harness_thumb.c), [`ipc_harness.S`](../tests/ipc_harness.S) связываются с настоящим собственным ядром. Factory bytes в этот fixture не загружаются. Python задаёт только память/MMIO и доставку IRQ через banked CPU state; C bodies, IPC, timer, callbacks, context switch и return trampolines исполняются инструкциями.

ARM A ждёт semaphore3 с timeout1; Thumb B ждёт semaphore1 бесконечно. Controller даёт1: оба остаются WAIT. Второй tick вызывает timeout A и semaphore cleanup, который будит B. Затем задачи проходят AND flag wait, queued message и direct handoff, delay0/2, termination отдельной WAIT victim, удаление flag с−51, priority mailbox и mailbox timeout. Отдельный callback на первом tick отменяет соседний timer.

Ожидаемый log: `10,20,30,11,21,12,13,22,14,23,31,15,60,16,32,17,18,33,24,34,25,35`. Проверены все 22 события, 9 WAIT transitions, 8 wake transitions, точный возврат каждого завершаемого API call к прежнему task SP и единственное намеренно прекращённое victim ожидание. Проверены конечные task states, пустой coalesced heap, три owned stack frees, guards, faults0, семь read-index4/ACK0xFFFFFFEF пар.

Lifetime monitor запрещает guest доступ к освобождённому payload до повторной allocation, кроме реально отслеженных allocator entry/return scopes; в конце scopes сбалансированы. Независимый guest-only контроль исполняет дополнительный STR в уже освобождённый victim payload. Полная проверка его отвергает, а вариант с отключённым только lifetime monitor принимает тот же ошибочный guest. Это доказывает чувствительность к конкретному дефекту; общий memory-safety proof не заявляется.

Host отрицательные контроли отключают semaphore rescan, ошибочно выдают success при delete, запрещают правильный higher-priority immediate take, пересоздают continuation при wake и сдвигают timer на tick раньше. Все пять испорченных копий отвергнуты. Оригинальные firmware sources при этих проверках не менялись.

## Что ещё мешает полной открытой прошивке

| Область | Текущее состояние | Необходимая работа |
|---|---|---|
| Decode/загрузка оригинала | Проверена software-модель и происхождение секций | Аппаратный эталон распаковки, точные memory/SoC assumptions |
| Полная RTOS | Scheduler, IRQ, heap, lifecycle, три IPC primitives и timers исполняются | Mutex inheritance/ceiling, suspend/resume WAIT, priority change, дополнительные IPC/pools, полная resource cleanup и требуемые application syscalls |
| Полное время/IRQ | Software event queue, delays и synthetic IRQ работают | Физический timer clock/MMIO, vectors/startup integration, latency/stack sizing, аппаратные IRQ/FIQ interactions |
| Kernel boot | Компонент собирается, test fixtures запускают тестовые entry | Реальный `m1_kernel_entry` остаётся undefined; нужен полный orchestrator и boot path |
| Драйверы | Есть отдельные статические контракты, недостаточно для замены | Sensor/ISP, lens/shutter, NAND/SD/filesystem, display/touch, USB/HDMI, Wi-Fi/BLE, DMA/сопроцессоры, power/calibration |
| Приложение камеры | Тестовые задачи, не camera application | Съёмка/запись/preview, UI, управление экспозицией, файлы и сетевой протокол |
| Образ/восстановление | Flashable open image не создан | Reproducible image packaging, verified startup, резервные копии/восстановление и согласованные аппаратные испытания |

Нельзя оценить готовность процентом от количества найденных функций или пройденных assertions. Существующие старые заявления об UVC, ESTEG code execution, процессоре и патчах не получают подтверждения автоматически от нового IPC milestone. Отсутствие камеры ограничивает аппаратные выводы, но не препятствует следующей офлайн реализации требуемых kernel/driver contracts.

## Воспроизведение

Нужны уже установленный ARM toolchain и Unicorn; output directories/files должны быть новыми. Это локальные команды без обращения к камере:

```sh
python3 -m unittest discover -s open-firmware/tests -v
python3 open-firmware/tools/build_ipc_fixture.py --output /tmp/m1-ipc-new
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_ipc_runtime.py --build /tmp/m1-ipc-new --output /tmp/m1-ipc-946-new.json --cpu-model 946
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_ipc_runtime.py --build /tmp/m1-ipc-new --output /tmp/m1-ipc-926-new.json --cpu-model 926
```

Текущая [сборка](../evidence/ipc-timers/verified-core/build.json), [execution fixture](../evidence/ipc-timers/verified-execution/build.json), [проверка целостности](../evidence/ipc-timers/integrity-check.json) и [MANIFEST](../evidence/MANIFEST.json) связывают исходники с доказательствами. Исторические builds/proofs/reports сохранены; они не переписываются под текущие SHA.
