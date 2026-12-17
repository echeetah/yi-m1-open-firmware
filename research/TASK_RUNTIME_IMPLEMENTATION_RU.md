# Собственное выполнение ARM/Thumb задач, lifecycle и heap

Исторический этап: текущая реализация IPC, software timers и повторные проверки описаны в [IPC_TIMERS_IMPLEMENTATION_RU.md](IPC_TIMERS_IMPLEMENTATION_RU.md). Ограничения отсутствия IPC ниже относятся к состоянию task-runtime этапа; его доказательства сохранены.

17 октября 2026. Камера недоступна. Проверки выполнены офлайн, без записи камеры, SD или её настроек. Это следующий этап после [IRQ](IRQ_IMPLEMENTATION_RU.md) и [контракта lifecycle](TASK_LIFECYCLE_CONTRACT_RU.md).

**Продвижение подтверждено исполняемым кодом: собственные ARM- и Thumb-C задачи переключаются, вытесняются из IRQ, завершаются и запускаются заново. Собственный allocator освобождает стек удаляемой текущей задачи после физического перехода на отдельный bootstrap-стек. Полная открытая прошивка камеры ещё не создана.**

## Доказательства и пределы вывода

| Утверждение | Доказательство | Что этим не установлено |
|---|---|---|
| Собственный task runtime исполняет C-задачи | [ARM946](../evidence/task-runtime-final-arm946.json), [ARM926](../evidence/task-runtime-final-arm926.json), по две программы в каждой модели | Работа на silicon, всех возможных программ и периферии |
| Сохранены ранее проверенные CPU-контракты | `task-irq-final-arm*.json`, `task-dispatch-final-arm*.json`, `task-cp15_backend-final-arm*.json`, `task-task_context-final-arm*.json` | Эквивалентность аппаратного распаковщика и реального IRQ-контроллера |
| Heap сохраняет live payload и обнаруживает выбранные повреждения | [ASan/UBSan heap](../evidence/task-memory-sanitizers/heap.json), [команды и хеши](../evidence/task-memory-sanitizers/provenance.json) | Полная защита произвольного повреждения памяти или stale aliases |
| Lifecycle соответствует независимой модели очередей/состояний | [12 000 шагов](../evidence/task-memory-sanitizers/task-core.json) | Host64 тест не исполняет ARM-переключение |
| Проверка обнаруживает выбранные ошибки стека | [Независимые отрицательные контроли](../evidence/task-runtime-review/runtime_mutation_review.json) | Доказательство отсутствия любых use-after-free |
| Проект собирается и локальные тесты проходят | [51 тест](../evidence/all-tests-task-final.txt), [сборка компонента](../evidence/task-verified-build/build.json), [сборка программы](../evidence/task-execution-verified/build.json) | Готовое обновление камеры |

Новый execution fixture не загружает ни одного vendor byte: он связывает собственный компонент с собственными C/assembly тестовыми задачами. Старые сравнительные проверки отдельно исполняют штатные инструкции из выбранной модели `sequential-zero-ring-v1`: `.text` SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Эквивалентность этой модели аппаратной распаковке остаётся непроверенной. Две модели одного Unicorn не являются двумя независимыми эмуляторами.

## Реализованная часть

[`m1_task.h`](../firmware/include/m1_task.h), [`task_core.c`](../firmware/src/task_core.c), [`task_runtime.c`](../firmware/src/task_runtime.c), [`task_runtime.S`](../firmware/src/task_runtime.S) задают собственные структуры, API и ABI. Они не используют vendor TCB или закрытые функции. Приоритеты API — 1..32; внутри очередь выбирает минимальный приоритет и FIFO среди равных. Текущая задача остаётся в READY-очереди. ID переиспользуются FIFO; увеличивающееся поле generation не делает публичный numeric-ID интерфейс защищённым от stale-ID.

Поддержаны create, start, delete dormant, terminate другой READY, yield, обычный возврат entry, self exit и self exit-delete. RETIRING резервирует ID/стек до bootstrap cleanup. WAIT, suspended cleanup, wait resources, held mutexes и kernel-lock cleanup не реализованы: неподдержанные операции возвращают явную ошибку. Успешных пустых заглушек для очистки ресурсов нет.

Каждый новый/перезапускаемый кадр получает все 19 слов по собственной политике: r0/r1 — аргумент/exinf; r2..r11 и restore_r12 — нули; context_mode — 0; user_sp — stack top; user_lr/svc_lr — nonreturning trampoline; CPSR — SVC 0x13 либо Thumb SVC 0x33; PC — entry без Thumb bit. Только пять слов исходного factory seed имеют прежний прямой oracle; инициализация остальных 14 — собственное проектное решение. Frame top−76 имеет остаток 4 по модулю 8; восстановленный SP=top выровнен на 8.

Validation строже наблюдавшегося vendor API: nonnull entry, ARM alignment, ограничение размера до округления, minimum256, корректный external stack и непересекающиеся диапазоны. Минимум256 не гарантирует достаточность стека произвольной C-программы. External stack не пересекается с manager/pool/heap metadata/bootstrap и другим live/dormant/retiring стеком. Если он находится внутри kernel heap, нужен точный адрес живой allocation достаточной длины; ownership остаётся у caller.

Runtime работает single-core в privileged ARM SVC; вызовы из Thumb C проходят interworking. Операции сериализованы IRQ/FIQ masks. Обычный dispatch допускается при current!=NULL, depth0, guard0, исходных I/F=0 и next!=current. Bootstrap publication при current=NULL не вызывает обычное сохранение задачи. Повторный runtime init отклоняется даже до первого run. Установка vectors и периферии сюда не входит.

## Освобождение текущего стека

Порядок self retirement проверяется настоящими инструкциями:

1. Маскируются IRQ/FIQ, устанавливается dispatch guard; текущая задача снимается с READY и становится RETIRING. Её ID и стек ещё заняты.
2. Assembly переносит физический SVC SP на отдельный bootstrap top, затем передаёт управление C cleanup.
3. Cleanup очищает current; при exit заново создаёт dormant frame и сохраняет стек, при exit-delete освобождает только owned stack и возвращает ID.
4. Force-first-dispatch запускает выбранную задачу. Старый continuation удалённой задачи не сохраняется.

Монитор проверяет SP, state, masks и current на входе cleanup/free. После успешного free он запрещает guest read/write освобождённого payload вне реально исполняемых allocator calls до повторной allocation. Metadata/coalescing внутри allocator разрешены; на завершении нет незакрытых allocator scopes. Это ограниченный монитор данных программ, не общий memory-safety proof.

Независимый reviewer выполнил два guest-only отрицательных контроля на предыдущем хеше verifier `7bd7b300…fd435`: удаление инструкции SP switch и дополнительный STR в уже освобождённый payload. Оба отклонены. При явном отключении lifetime monitor второй ошибочный guest проходит остальные event/stats/guard проверки: это показывает, почему одной проверки SP в момент free недостаточно. Последний verifier добавляет проверку баланса allocator scopes; исторический JSON не переписан под новый хеш.

Root повторил эти контроли на окончательном verifier и fixture с теми же результатами: [финальный replay](../evidence/task-runtime-review/runtime_mutation_review_final.json). Это повтор независимого тестового замысла, а не отдельный независимый reviewer.

## Собственный heap

[`heap.c`](../firmware/src/heap.c), [`m1_heap.h`](../firmware/include/m1_heap.h) реализуют first-fit, alignment8, split, coalescing, проверку границ/целостности до mutation и query точной живой allocation. Header кодируется байтами, имеет четыре size_t: 16 байт на ARM32, 32 на host64. Heap object неподвижен и находится вне arena; caller сериализует все операции, включая stats/validate. Метаданные не являются криптографически защищёнными.

Нулевые, переполненные, исчерпанные и повреждённые allocation requests не изменяют heap. Foreign/interior frees отклоняются; после coalescing прежняя граница может давать INVALID_POINTER вместо DOUBLE_FREE. **ABA остаётся ограничением:** старый указатель способен освободить новую allocation по повторно использованному адресу. Ownership/lifetime обязан соблюдать caller. Arbitrary supplied memory mapping/accessibility валидатор не доказывает.

Независимый host harness выполнил 30 000 операций, 14 247 allocations, проверял содержимое всех live payloads и финальное слияние в один свободный блок. Проверены 96 однобайтных повреждений выбранных headers, overflow/exhaustion, interior/foreign/NULL free и отсутствие mutation при ошибке. ASan/UBSan прошли на текущих исходниках. ARM32 allocator дополнительно реально исполняется внутри task fixture; 30 000 host операций не выдаются за ARM replay.

## Что выполняют тестовые задачи

[`task_harness.c`](../tests/task_harness.c), [`task_harness_thumb.c`](../tests/task_harness_thumb.c), [`task_harness.S`](../tests/task_harness.S) содержат пять ролей:

- A ARM и B Thumb с равным приоритетом обмениваются CPU через yield. A создаёт высокоприоритетную H.
- В первой программе A запускает H обычным API; во второй H запускается исполняемым wrapped IRQ callback. IRQ callback отвергает terminate текущей A и не вызывает обычный dispatcher внутри IRQ.
- H возвращается из C entry через trampoline и становится dormant; A удаляет H, завершает B и перезапускает её с новым аргументом, затем удаляет себя.
- B входит в Thumb entry заново. Старый код после первого yield, содержащий failure sentinel999, не достигается. B возвращается и становится dormant.
- C с external stack проверяет состояния и heap, удаляет B, удаляет себя без освобождения external buffer. D с external stack проверяет итог: остальные slots свободны, heap пуст и coalesced, faults нет.

Без IRQ event log: `10,20,11,30,12,13,14,21,40,41,50`. С IRQ между11 и30 появляется25. Проверяются четыре bootstrap retirements (H,A,B,C), три owned frees (H,A,B), два обычных C returns, все конечные состояния, четыре stack/arena guards и MMIO read/ACK. IRQ подаётся искусственно через banked CPU state; настоящее устройство не инициирует его.

На окончательном компоненте повторно прошли 440 IRQ execution cases, 448 registration comparisons, 48 direct-dispatch, 36 CP15 и 16 frame-seed cases. Это разные контролируемые наборы; четыре C-программы — отдельная интеграционная проверка. Host lifecycle harness сопоставляет 12 000 переходов с отдельной моделью состояний/priority/FIFO; дополнительно проверяет ошибки head/next/tail free-list без allocation/free потерь.

## Найденные ошибки и исправления

[Независимое review](TASK_RUNTIME_REVIEW_RU.md) сохраняет первоначальные snapshots и воспроизводимые результаты. В собственной предварительной реализации найдены и исправлены overlapping external stacks, leak при corrupt free_head, принятие неизвестного state3. Затем закрыты повторная инициализация runtime с live dormant allocation и неполная проверка free-list next/tail до mutation. Эти находки относятся к нашему новому коду, не к заводской прошивке.

Отдельно [IRQ terminate current](IRQ_TERMINATE_CURRENT_RU.md) установил смешанное поведение штатных инструкций при неподдержанном контексте вызова. Современная официальная спецификация запрещает этот task-independent context; exact historical version неизвестна. Это не доказанный hardware/factory bug. Наш API явно отклоняет termination из IRQ.

## Воспроизведение и дальнейшая работа

Существующие output directories не перезаписываются; для нового запуска нужны новые пути. Требуются установленный ARM toolchain и Unicorn. Ни одна команда ниже не обращается к камере:

```sh
python3 open-firmware/tools/build_boot_component.py --output /tmp/m1-core-new
python3 open-firmware/tools/build_task_fixture.py --output /tmp/m1-tasks-new
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_task_runtime.py --build /tmp/m1-tasks-new --output /tmp/m1-tasks-946-new.json --cpu-model 946
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_task_runtime.py --build /tmp/m1-tasks-new --output /tmp/m1-tasks-926-new.json --cpu-model 926
python3 -m unittest discover -s open-firmware/tests -v
```

Полный releasable kernel entry отсутствует: relocatable component оставляет `m1_kernel_entry` undefined, а fixture предоставляет тестовую функцию. Ещё нужны waits/timeouts, timers, IPC/synchronization, resource cleanup, platform vectors/startup integration, драйверы sensor/ISP/storage/display/lens/USB/Wi-Fi, приложение, образ обновления и процедура восстановления. Следующая работа может продолжаться офлайн; аппаратные выводы отложены до доступности камеры и согласованного плана испытаний.

Итоговая [проверка целостности](../evidence/task-runtime-integrity-check.json) связывает текущие сборки, доказательства и оригинал. [MANIFEST](../evidence/MANIFEST.json) сохраняет хеши; предыдущий manifest оставлен отдельным историческим файлом. Исходный firmware SHA-256 — `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`.
