# Открытый IRQ-путь: вход, обработчик, отложенное переключение и возврат

Исторический этап: текущая сборка, повторённые регрессии и исполнение C-задач описаны в [TASK_RUNTIME_IMPLEMENTATION_RU.md](TASK_RUNTIME_IMPLEMENTATION_RU.md). Сохранённые ниже результаты и хеши относятся к IRQ-этапу.

17 октября 2026. Продолжение [собственного диспетчера](DISPATCH_IMPLEMENTATION_RU.md). Камера недоступна; всё ниже выполнено офлайн, без записи устройства или носителей.

**Реализован и исполнен собственный ARM IRQ-путь с переносом кадра на SVC-стек, вложенным IRQ и отложенным переключением задачи. Штатные и собственные инструкции совпали по проверяемому состоянию в двух моделях CPU. Аппаратная доставка IRQ, семантика контроллера, установка векторов и полная RTOS ещё не подтверждены.**

Все штатные инструкции в этих проверках взяты из явно выбранной модели `sequential-zero-ring-v1`: `.text` длиной 4 445 304 байта, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Аппаратная эквивалентность декодирования остаётся непроверенной; CPU replay доказывает соответствие именно этим байтам.

## Собственные исходники

[`irq.S`](../firmware/src/irq.S) содержит вход IRQ, wrapped callback, перенос banked exception-frame, четыре условия deferred dispatch и exception return. В [`dispatch.S`](../firmware/src/dispatch.S) экспортирована скрытая внутренняя точка `m1_dispatch_from_exception`: она принимает уже готовый 16-байтный хвост SVC-кадра. Переход IRQ в обычный direct-call entry создал бы лишний хвост и неверный адрес продолжения.

[`irq_state.c`](../firmware/src/irq_state.c) предоставляет собственные primary/secondary tables по 256 записей, nesting counter и API регистрации. [`m1_irq.h`](../firmware/include/m1_irq.h) задаёт предусловия и отдельные ABI raw/wrapped handlers. Исходники не содержат vendor byte arrays или вызовов закрытых функций. Globals и минимальный switch descriptor остаются собственными; бинарная совместимость с vendor TCB не заявляется.

Контроллерный read возвращает `read32(0x22800000)&0x7f`. ACK записывает:

```text
address = 0x22800004 + 4 * (index >> 5)
value   = ~(1u << (index & 31))
```

Подтверждены четыре банка ACK для индексов 0–127. ACK выполняется до пропуска handler для специального index31. Это observed complement-write pattern; аппаратный смысл clear/ack остаётся выводом по коду, а не измеренным свойством silicon. Собственный ACK leaf временно маскирует I/F, затем восстанавливает их отдельно. Он предназначен только для уже ограниченного entry индексом 0–127; публичного standalone ABI с проверкой произвольного index нет.

В штатном коде controller base хранится по `0xC14DE47C` и устанавливается `0x5ae8`. В собственном backend использован установленный адрес напрямую. Поэтому сравнение предполагает уже выполненную binding/SoC initialization; динамически переназначенный или NULL controller base не является поддержанным входом.

Регистрация принимает attr0 raw или attr1 wrapped; unknown bits дают −11, index≥256 — −17. NULL descriptor очищает обе таблицы. Обновление secondary→primary и очистка primary→secondary выполняются под I/F masks. Собственный API **не вызывает scheduler автоматически** после регистрации: интеграция critical-exit принадлежит будущему ядру. В сравнении штатного API `current==next` исключает его optional scheduling branch. Индексы 128–255 регистрируют отдельный preframed software entry; его исполнение данным набором не проверено.

## Что исполняет проверка

[`verify_irq.py`](../tools/verify_irq.py) запускает настоящие штатные `0x5074`, `0x4ecc`, `0x4f4c`, controller helpers, registration `0x51c8` и dispatcher, затем собственный скомпилированный код. Функции не пропускаются. Synthetic ARM/Thumb handlers из [`irq_harness.S`](../tests/irq_harness.S) также исполняются машинными инструкциями в обоих guests; Python не подменяет callback result. Отдельный [`build_irq_fixture.py`](../tools/build_irq_fixture.py) собирает этот тестовый образ по `0x20000000`; он не входит в firmware component.

Доставка IRQ задаётся явно: старый CPSR копируется в SPSR_irq, включаются IRQ mode и I-bit, очищается T, LR_irq задаётся как interrupted PC+4. Сам CPU/controller не инициирует асинхронное исключение. MMIO input предоставлен моделью, а каждое чтение/запись, адрес, значение и I/F masks в момент ACK записываются в ledger. Поведение настоящего pending/priority/clear register не моделируется.

Различия адресов globals, wrapper и saved-frame offset явно нормализованы. Собственный ACK использует меньше временного IRQ-stack, чем штатная цепочка helper calls. Высшая занятость стека сохраняется отдельно для каждой реализации, а не выдаётся за совпадение instruction-by-instruction timing.

## Результаты на ARM946 и ARM926

В каждой модели прошли:

- **207 обычных IRQ-сценариев**: все 128 ACK indices; 72 комбинации выбранных gates (depth/guard −1,0,1 × I/F masks × same/different ready); три дополнительных ARM/Thumb task cases; raw-valid и Thumb callback; NULL current под guard; controller input с high bits перед mask7F.
- **Один nested IRQ** с исполняемым callback, который сохраняет LR и явно открывает IRQ. Проверены depth `1→2→1→0`, два saved PC/status, отсутствие преждевременного dispatch, восстановление промежуточных registers/SP и поздний возврат к interrupted task.
- **12 IRQ-over-dispatch-save случаев**: IRQ внедряется на каждой границе инструкции shared-save `+0x10..+0x3c`, где IRQ/FIQ ещё разрешены. Проверяется точный возврат к прерванному участку, сохранность частичного кадра и scratch registers, единственный save и последующий resume A. После очистки software guard при restore hardware masks всё ещё `0xc0`; это также проверяется по trace.
- **224 registration cases**: 7 index boundaries × 8 descriptors/attributes × все четыре I/F combinations. Проверены результаты, все байты обеих таблиц, отсутствие изменений при ошибке, r4–r11/SP и прочие банки. Выполнение software entry≥128 сюда не входит.

Итого **440 IRQ-сценариев исполнения** (414 обычных + 2 nested + 24 IRQ-over-save) и **448 сравнений регистрации**. Внутри них проверены **34 возврата к ранее прерванной A** через настоящий второй вызов dispatcher; это подмножество, не дополнительные 34 сценария. Пользовательское приложение камеры и task bodies в этом наборе не исполнялись.

Проверяются r0–r12, flags/T/I/F, PC, user-bank SP/LR, active SVC SP/LR, IRQ stack unwind, FIQ/ABT/UND sentinels, все 76 bytes saved task frame, неизменность выбранного frame до переключения, полные descriptor canaries и порядок globals/MMIO. Stack guards ограничивают исследованные объёмы записи, но не устанавливают достаточный размер стека для настоящих драйверных callbacks.

Отрицательные depth/guard и masked interrupted states нужны для проверки branch semantics; это counterfactual test inputs, не утверждение, что hardware IRQ способен приходить при I=1 или что отрицательный nesting является нормальным состоянием ядра.

## Контроли и независимый аудит

В каждой CPU-модели отдельно подтверждено:

1. Raw primary, написанный как обычный AAPCS callback и портящий r0–r2, возвращается с испорченными task registers. Это отрицательный ABI-контроль; wrapped callback с таким же разрешённым clobber восстанавливает их.
2. NULL handler и unprotected `current=NULL,next!=NULL` приводят к отказу модели, как и штатный путь. Это нарушения предусловий, не доказанные заводские crashes. Bootstrap обязан удерживать guard/masks до появления допустимого current/first-dispatch состояния; незарегистрированные линии нельзя открывать.
3. Guest-only mutation пропускает F-only gate и ошибочно переключает задачу, хотя guest доходит до target.
4. Guest-only mutation меняет shift для ACK bank; task возвращается, но адрес MMIO записи становится неправильным и контроль обнаруживает это. Файлы не изменяются.

Независимый [controller/source/object review](IRQ_CONTROLLER_REVIEW_RU.md) не нашёл критического расхождения ASM с восстановленным контрактом. Он обнаружил два пробела покрытия verifier: лишняя запись в descriptor и нарушение AAPCS callee-saved при binding. Добавлены проверки всех descriptor/table bytes и r4–r11/SP/banks. В `evidence/irq-controller-review/verifier_review_extensions.json` и `verifier_review_extensions_current.json` сохранены guest-only контрпримеры: усиленный verifier отвергает обе мутации, явно ослабленный контроль пропускает соответствующую ошибку. Третий контроль в `mask_restore_review.json` показывает, что проверки только masks0/C0 пропускают ошибку восстановления отдельных I/F bits, тогда как текущие четыре combinations её отвергают. Snapshot SHA фиксирует проверявшуюся ревизию; последующие расширения profiles и sweep сохранены отдельно в итоговых proofs.

Предыдущий ограниченный Python IRQ model с 1280 комбинациями остаётся [историческим аналитическим доказательством](IRQ_RETURN_CONTRACT_RU.md). Его нельзя складывать с CPU replay или объявлять независимым CPU emulator.

## REA/Ghidra: границы доверия

Целевые окна созданы только из SHA-checked decoded `.text` с сохранением VMA/file offsets в `evidence/irq-rea/window-provenance.json`. Начальный импорт большого startup window не создал procedure entries для IRQ; ошибки сохранены, numeric/file-offset fallback не принимался.

Focused import дал:

- entry5074 Evidence `ev_1e188827f8ea8319a56c7dd8454c46e24c5953dfd039eecaafb0f78bb836efc1`;
- return4f4c Evidence `ev_ce234522da73f24daaad5409f6e3a317a99d685964d0373ddde9f95ff97cf68b`, body `0x4f4c..0x4ffb`.

Ghidra при entry5074 включила literal `0x50d4..0x50d7` в guessed body после внешнего BL return-helper. Этот extent не принят как executable boundary: literal pool подтверждён отдельными references/байтами, реальный helper возвращается exception-return, а не обычным C-return к pool. Снимки и полные dossiers сохранены. Псевдокод не является источником истины о banked registers, stack ABI или silicon.

## Актуальные файлы и повторение

Сборка: `evidence/irq-verified-build/build.json`. Все firmware sources, commands, objects и fixture закреплены SHA; undefined dependency по-прежнему `m1_kernel_entry`, означающая отсутствующее полноценное ядро, драйверы и приложение.

| Доказательство | Результат |
|---|---|
| `evidence/irq-final-arm946.json`, `irq-final-arm926.json` | По 207 ordinary + 1 nested + 12 save-window; по 224 registration; controls |
| `evidence/irq-dispatch-arm946.json`, `irq-dispatch-arm926.json` | Повторно 48 direct/first сценариев, включая 32 B→A resumes |
| `evidence/irq-platform-arm946.json`, `irq-platform-arm926.json` | Повторно 36 CP15/startup scenarios |
| `evidence/irq-context-arm946.json`, `irq-context-arm926.json` | Повторно 16 frame seed scenarios |
| `evidence/all-tests-irq.txt` | 49 unit/integration tests passed; ELF RX/RW separation и IRQ exports проверены |

```sh
python3 open-firmware/tools/build_boot_component.py --output /tmp/m1-irq-new
python3 open-firmware/tools/build_irq_fixture.py --output /tmp/m1-irq-handlers-new
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_irq.py --build /tmp/m1-irq-new --fixture /tmp/m1-irq-handlers-new --output /tmp/m1-irq-946.json --cpu-model 946
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_irq.py --build /tmp/m1-irq-new --fixture /tmp/m1-irq-handlers-new --output /tmp/m1-irq-926.json --cpu-model 926
```

В этой сессии использованы существующий cross compiler и pinned Unicorn2.1.4 из отдельного временного dependency directory. JIT запускался вне Codex sandbox; sandbox SIGILL132 не считался пройденной проверкой. Каталоги и JSON должны быть новыми. Более ранние candidate/prototype proofs оставлены исторически; их counts/SHA не подменяют актуальные `irq-final-*`.

## Что остаётся до полной открытой прошивки

Установка ARM vectors, аппаратные IRQ enables/priority/clock/reset и настоящий timer demux ещё не подключены к самостоятельно загружаемому образу. FIQ vector/support, другие exception paths и preframed software ABI не проверены. Реальные MMIO clear/reload semantics и частота tick требуют matched документации либо аппаратного измерения.

Следующий собственный компонент — lifecycle задач и allocator/stack ownership. [Новый проверенный статический контракт](TASK_LIFECYCLE_CONTRACT_RU.md) содержит create/start/delete/terminate/self-exit, ошибки и зависимости wait/mutex. Root повторил разбор 627 инструкций с 55 opcode anchors и 364 математических случая; это ещё не исполнение lifecycle. Self-delete требует ухода с собственного stack до его reuse; WAIT termination нельзя заменить успешным пустым hook. Возможное взаимодействие terminate-current-from-IRQ с dormant frame пока не закрыто полной CPU-трассой.

Полноценные scheduler policies, IPC/waits, kernel lock, allocator, драйверы sensor/ISP/storage/lens/display/radio, приложение и deployable image остаются частью исходной цели. Недоступность камеры ограничивает аппаратное подтверждение, но офлайн-реализация этих частей продолжается.
