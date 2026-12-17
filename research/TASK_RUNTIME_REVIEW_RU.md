# Независимый дизайн-review task manager/runtime

Это preimplementation review собственного lifecycle, а не утверждение готовой реализации. Root реализует `task_manager.c`/`task_runtime.S`; на момент чтения этих файлов ещё нет. Reviewed dependencies: `TASK_LIFECYCLE_CONTRACT_RU.md`, existing ready queue/context/dispatch/IRQ contracts. Firmware/build source здесь не изменяется; камера, сеть и MCP не используются.

**Ключевой критерий:** self exit должен физически уйти с active task stack до dormant-frame seed и освобождения/reuse этого stack. Bootstrap publication при current=NULL не должно попадать в normal dispatcher, который без проверки пишет `[current+saved_frame_offset]`.

## Источники и границы доказательств

- Заводской lifecycle восстановлен из corrected software-model `.text`, SHA256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`; anchors `create2EAC`, delete3008/3048, start312C, cleanup3224, selfexit32A0, selfdelete3350, terminate33E0, dormant3940. Hardware decode identity не подтверждена.
- Собственные `firmware/src/ready_queue.c`, `dispatch.S`, `include/m1_context.h`, `m1_irq.h`: actual inputs с SHA в `evidence/task-runtime-review/design_checks.json`.
- `evidence/task-runtime-review/design_checks.py` — только abstract invariant model: 192 normal-gate combinations, два retirement traces и семь отрицательных temporal/ownership cases. Это **не исполнение нового C/ARM runtime**.

```sh
python3 open-firmware/evidence/task-runtime-review/design_checks.py
```

## State machine, очередь и handles

Минимальный безопасный scope: `FREE → DORMANT → READY → DORMANT/FREE`, с промежуточным `RETIRING` для self exit/delete. Если текущая политика оставляет running task в ready queue, current имеет state READY и остаётся queued: `current` означает выбор CPU, не отдельный узел очереди. Existing ready queue — FIFO per priority, internal priority0 highest; её функции требуют external serialization и initialized/live nodes.

| Invariant | Зачем нужен |
|---|---|
| FREE не owns stack и не queued; ID lookup отклоняет slot | Исключает use-after-delete и повторное освобождение |
| DORMANT owns/retains stack, имеет complete frame, node detached | Повторный start строится из entry, не старого continuation |
| READY всегда queued в своём manager queue с согласованным priority | `next=peek(highest priority)` остаётся проверяемым |
| RETIRING не queued и не доступен free-slot allocator | Нельзя переиспользовать TCB, пока bootstrap cleanup держит его pointer |
| `next` соответствует queue peek после каждого committed transition | Нельзя разрешать interrupts с next на deleted/dormant object |
| current меняется только dispatcher/специальным retirement path | Обычный create/start не присваивает CPU ownership |
| Ready link reinitialization только detached node | `m1_ready_node_init` live queued node разрушит чужие links |
| IDs переиспользуются только после полного delete commit | Нужен generation либо явный documented stale-ID/reuse contract |

Если выбрана другая политика running detached from ready queue, это допустимый собственный дизайн, но он требует отдельного выбора `next=current` при отсутствии более приоритетных runnable tasks и другой совокупности invariants; существующий queue/dispatcher не решает это автоматически.

Операции на queue/current/next должны выполняться под одной IRQ/FIQ exclusion областью. Error path не должен оставлять частично изменённые state, owner, links, bitmap/count или next. Structural corruption — отдельная ошибка/fail-stop policy, не обычный «task не найден».

## Create, complete frame и ownership ошибок

Безопасная own validation может быть строже vendor, но это надо назвать собственным API: nonnull packet/entry, accepted attrs, priorities range, size bounds до rounding/addition, aligned external buffer, nonwrapping base+size. Caller-provided stack не становится heap-owned. Huge/negative/overflow inputs отклоняются до allocation/frame stores.

| Сценарий | Stack ownership после операции | Ошибка/эффект |
|---|---|---|
| Invalid packet/entry/attrs/priority/size | Без изменения | Никакой allocation/queue mutation |
| Owned allocation вернул NULL | Caller ничего не передал | Ошибка allocation, не free(NULL) |
| Allocation успешна, free TCB pool пуст | Allocated stack освобождён ровно один раз | Нет leaked stack/slot; free вне active stack |
| External buffer + pool full | Caller сохраняет buffer | Никогда не free caller buffer |
| Create успешен | Manager owns allocated stack либо хранит explicit external ownership | DORMANT slot не queued |
| Delete dormant owned | Release ровно один раз, slot становится FREE после commit | Повторный delete не вызывает release |
| Delete dormant external | Buffer остаётся caller-owned | Slot FREE без heap release |
| Exit/terminate to dormant | Stack сохранён | Restart не выделяет новый stack |
| Unimplemented WAIT/mutex/suspend cleanup | Без изменения | Явный UNSUPPORTED/BAD_STATE; никогда no-op success |

Stack range должен не пересекаться с bootstrap stack, TCB/manager metadata и другим live/dormant/retiring task stack. Если API не умеет валидировать mapping/accessibility или внешние aliases, это explicit caller precondition. Heap allocator гарантирует непересечение owned allocations лишь в своей arena; external buffers требуют отдельной политики.

`m1_context_seed` намеренно пишет только **пять** известных vendor words (`known_word_mask=0x51003`), поэтому одного вызова недостаточно для безопасного нового task runtime. Новый safe frame должен независимо определить все19 words:

- r0=start argument, r1=exinf; r2–r11 и restore_r12 — deterministic own values;
- context_mode — explicit own initial token;
- user_sp/user_lr — explicit safe values, а не мусор из stack; их наличие не означает поддержку User-mode tasks;
- svc_lr — nonreturning task-return/exit trampoline, или PC — startup trampoline, который вызывает entry и затем exit;
- CPSR mode SVC, T соответствует entry; flags/I/F — explicit policy;
- PC=entry&~1 либо own startup trampoline с явно описанным вызовом ARM/Thumb entry.

Top stack должен иметь8-byte alignment. Frame76bytes располагается по top−`0x4C`, поэтому saved-frame address имеет mod8=4, а восстановленный **SP=top снова mod8=0**. Нельзя «исправить» frame alignment округлением самого frame address к8 с сохранением прежнего dispatcher layout. Минимум256 — vendor input contract, не доказательство достаточности произвольной C stack depth; canaries/high-water нужны отдельно.

Return-from-entry — обязательный сценарий: LR trampoline должен корректно принимать возврат ARM и Thumb entry, сохранять alignment, не возвращаться на caller continuation и игнорировать произвольное C return-value, если API exit без аргументов.

## Scheduling gate и контекстные ограничения

Обычный `m1_dispatch()` допустим только если одновременно:

1. Current — валидный живой task descriptor с active writable stack.
2. Исполнение в ARM SVC task API context; не IRQ/FIQ/ABT/UND callback. Thumb task может вызвать ARM API interworking, но direct dispatcher entry остаётся ARM.
3. Depth==0 и dispatch_disabled==0.
4. **Исходные** I/F до critical section обе0; F-only так же запрещает schedule, как I-only.
5. `next != current`.

Gate проверяется после committed queue mutation, но до восстановления старых masks, под исключением IRQ/FIQ. Normal dispatch сам делает save и позже возвращает эту задачу; нельзя восстановить caller masks/locals по чужому task stack или считать return немедленным. Для unscheduled path old masks восстанавливаются точно раздельно.

**Bootstrap:** при current=NULL допустим create/start/next publication, но normal dispatch всегда пропускается. First-dispatch устанавливает guard=1 и current=NULL до открытия interrupts и выбирает полноценный next frame. Это собственная безопасная интеграция, а не автоматическое сохранение всех vendor API edge behaviors.

**IRQ:** depth не является достаточным classifier контекста — raw primary handler может выполняться при depth0. Nonself terminate/delete/start-current должны сравнивать target с current независимо от depth; destructive current operation из IRQ надо отклонять. Иначе пересозданный dormant frame или freed stack может снова получить запись из IRQ-return `m1_dispatch_from_exception`. Этот interaction отдельно отмечен в заводском lifecycle audit; собственному runtime не следует наследовать его неопределённость.

Software dispatch-disabled на self exit: vendor path не отвергает его. Own API должен явно выбрать допустимое поведение: разрешённый noreturn retire обходится без normal save либо documented BAD_CONTEXT. Нельзя молча зависнуть в idle на dying stack или возвращать success без завершения задачи.

## Self exit/delete: предлагаемый безопасный порядок

1. Сначала validate task context/current/state и наличие configured retirement/bootstrap resource. Ошибка до commit возвращает нормальный documented error либо fail-stop для invalid noreturn entry; не оставляет half-retired current.
2. Mask I/F, установить dispatch_disabled=1. Снять current из ready queue, recompute/publish next, пометить slot RETIRING. Это всё ещё active stack; **не seed dormant frame и не free/reuse stack**.
3. Assembly noreturn retirement entry переносит SP на отдельный aligned bootstrap/service stack; TCB/manager pointer переносит в registers/metadata, не оставляет единственную ссылку на old stack. C bootstrap cleanup вызывается сSP%8=0.
4. Под guard и masks current становитсяNULL. Complete dormant seed для exit или release-owned/clear slot для self-delete выполняется уже на bootstrap stack. External buffer никогда не освобождается.
5. Завершить retirement metadata; only now slot допускает повторное использование. Затем force-first-dispatch на bootstrap stack; **не normal dispatcher**, который попытался бы сохранить dead context обратно.

Альтернатива — deferred retired-list и освобождение после переключения — также корректна при доказанном «no active SP in retired range», но free-list publication до cleanup запрещено. В одном single-core masked path bootstrap-before-free проще проверить.

`release_owned` callback не должен возвращать управление после частичного освобождения с неопределённым ownership. При allocator failure/corruption требуется явная fatal/error policy. Если hooks могут reenter manager/schedule, нужны отдельные правила; безопасный минимальный contract — nonblocking nonscheduling hooks под действующим guard. No-op wait cancellation/mutex-release не допускается в качестве временной реализации.

Особенно опасен exit-to-dormant: frame seed по top−76 может переписать ещё живые C locals/return addresses even без free. Bootstrap switch должен предшествовать **обоим** действиям, не только heap release.

## Meaningful integration tests после появления реализации

- Full-frame expected bytes для ARM/Thumb entry, argc/exinf/return-trampoline; первоначальное состояние r2–r12 и banked values отличается sentinels от старой stack memory.
- Create-owned/external; allocation failure; pool exhaustion после allocation; overflow/alignment/alias contracts; rollback exact once; invalid inputs не меняют hooks/queue/global state.
- Start twice, delete alive, terminate other READY→DORMANT, exit→restart fresh args/PC, IDreuse/stale policy; queue validate и next invariants после каждой операции.
- Normal gate Cartesian product currentNULL/valid, same/different next, depth−1/0/1, guard0/1, oldI/F0/40/80/C0, SVC/IRQ; negative depth не трактовать как zero.
- IRQ caller attempting to terminate numeric current → explicit reject, frame/ready/ownership untouched; noncurrent IRQ publication deferred until IRQ return.
- Task entry return ARM/Thumb → physical bootstrap SP switch → exactly-once release или dormant reseed → next task; trace stores/releases с проверкой live SP вне retiring stack.
- Old stack немедленно poisoned/reallocated release hook'ом: после free не должно быть guest stack read/write в этом диапазоне. Retired TCB повторно использовать только после cleanup.
- Current=NULL/next nonnull bootstrap: no normal save/null-descriptor write; real first-dispatch на next. Last runnable exit: idle/bootstrap с guard, не выдуманный успешный wait.
- Explicit unsupported WAIT/mutex/suspend/resource states сохраняют queue/frame/ownership, а не симулируют успешное освобождение.

## Текущий статус

Preimplementation design review готов. Реальное выполнение нового task manager/runtime, error rollback и physical stack retirement **ещё не проверено**. После появления root source и CPU verifier требуется отдельный current-source append с hash, конкретными findings и executable evidence; этот документ сам по себе не подтверждает реализацию.

## Read-only review новых task core и heap: executable evidence

Проверены появившиеся `firmware/src/task_core.c`, `include/m1_task.h`, `heap.c`, `m1_heap.h`. Старые и исправленные источники **сохранены отдельно**, чтобы последующие правки не стерли исходный контрпример. Parent source/build не изменялись.

- `evidence/task-runtime-review/initial-snapshot/manifest.json`: первоначальный task_core SHA256 `2f4b20c1d233eaba51a9c976fdf5b8aa5ec384381dfe48cac60f6a6b2d4f3bf1`, heap `bf5346043768e41734fa64c3bbe0a806a0920e8f533c0ba4c83c0f61ca1aa15c`.
- `current-snapshot/manifest.json`: исправленный на момент replay core `3e23f13cab26bf03c63cb4dde38ae96af7f5259579ed3d4c0f874e9f2a35b09b`, heap с allocation-query `e96bd41480685c5f6a623b419e1b794001eb3d261eed883d0231dde4bfdd84f6`.
- Все следующие execution results — **native host C под ASan+UBSan**, size_t/pointers64bit. Это не ARM runtime/physical stack retirement replay.

### Три найденных и исправленных дефекта core

| Исходный anchor | Воспроизводимый результат первоначального кода | Исправленный replay |
|---|---|---|
| Initial `task_core.c:84–86,99–102`: отсутствовала stack-overlap проверка | Два USER_STACK create на один aligned512-byte buffer возвращали IDs1/2. Dormant seed task2 менял frame task1: exinf `0x11111111 → 0x22222222`; validate возвращал0 | Второй create возвращает−17, первоначальный frame неизменён |
| Initial `task_core.c:86,92`: allocation до проверки corrupt free_head | При free_head=count возвращал−50, но heap allocated_blocks становилось0→1; allocated stack терялся | Проверка metadata до allocation:−50, allocated_blocks0→0 |
| Initial `task_core.c:186–198`: validator не ограничивал state enum | Task state3 с valid stack/detached node проходил validate0 | validate возвращает−50 |

`initial_findings.c/.json` и `current_findings.c/.json` содержат собственные reproducer и результаты обоих snapshots. Исходные дефекты не выдаются за bugs уже исправленного snapshot. Исправление overlap также проверяет manager/TCBs/heap-object/bootstrap и live-task ranges; USER_STACK внутри heap допускается только exact live payload pointer с достаточным requested length через `m1_heap_allocation_size`.

### Дополнительные core contracts, проверенные на исправленном snapshot

`current_contract.c/.json` подтверждают:

- все19 words Thumb dormant frame заданы deterministic policy, включая user/SVC LR trampoline; frame addressmod8=4, topmod8=0;
- start argument/exinf/PC, terminate→dormant→restart с новым argument без allocation;
- terminate numeric current отвергается;
- held_mutexes приводит к явному UNSUPPORTED без frame mutation;
- USER_STACK на свободный payload address heap отвергается, exact caller-owned live heap allocation допускается;
- delete USER_STACK не освобождает caller allocation, owned delete освобождает свой stack; после caller release и owned delete heap полностью coalesced;
- bootstrap alias отвергается.

Generation увеличивается в TCB при reuse, но public lookup принимает только numeric ID, без generation argument. **Защита stale-ID этим не доказана:** старый ID может обозначать новую задачу. Это допустимый documented reusable-ID contract, а не generation-safe capability API.

### Независимая проверка heap

`heap_independent.c/.json` на frozen initial heap под ASan+UBSan:

- 30 000 deterministic operations, 14 247 успешных allocations, integrity **всех live payloads перед каждым шагом**, alignment8, validation после каждого шага;
- foreign/interior/NULL free, проверка отсутствия arena/state mutation при отказе;
- финальная coalescing до одного free block с полной capacity;
- 96 one-byte flips в трёх allocated headers: validate/free/stats возвращают CORRUPT, alloc=NULL; arena и stats output при failures не изменяются;
- zero/overflow/exhaustion allocation не изменяет arena;
- repeated exact-boundary free обнаруживается; после coalescing прежняя boundary даёт INVALID_POINTER, как документировано;
- ABA контрпример подтверждён: stale pointer может освободить allocation по повторно использованному адресу. Header **явно** передаёт lifecycle/generation ownership caller; это не новый heap bug.

Нарушений заявленного heap contract в этих tests/read-through не обнаружено. XOR seals — структурный детектор повреждений, не криптографическая аутентификация произвольных атакующих metadata. Mapping/accessibility произвольного supplied arena не устанавливается validator. Heap критические sections не реализует: caller serializes every operation, что runtime обязан обеспечить. Host64 headers32bytes; ARM32 headers16bytes — host suite не доказывает target execution.

### Воспроизведение host evidence

Из корня workspace; `CASE=initial_findings` использует `SNAPSHOT=initial-snapshot`, а `current_findings/current_contract` — `current-snapshot`:

```sh
cc -std=c11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -g \
  -I open-firmware/evidence/task-runtime-review/current-snapshot \
  open-firmware/evidence/task-runtime-review/current_contract.c \
  open-firmware/evidence/task-runtime-review/current-snapshot/task_core.c \
  open-firmware/evidence/task-runtime-review/current-snapshot/heap.c \
  open-firmware/evidence/task-runtime-review/current-snapshot/ready_queue.c \
  open-firmware/evidence/task-runtime-review/current-snapshot/task_context.c \
  -o /tmp/yi-m1-independent-task-contract
/tmp/yi-m1-independent-task-contract

cc -std=c11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -g \
  -I open-firmware/evidence/task-runtime-review/initial-snapshot \
  open-firmware/evidence/task-runtime-review/heap_independent.c \
  open-firmware/evidence/task-runtime-review/initial-snapshot/heap.c \
  -o /tmp/yi-m1-independent-heap
/tmp/yi-m1-independent-heap
```

### Неполнота текущего review и следующие проверки

`current-snapshot` также сохраняет предварительные `task_runtime.c/.S`; физический bootstrap retirement и task-return trampoline пока не исполнялись независимым reviewer. Read-through показывает нужный порядок: exit_common masks/guard→begin_retire→publish→assembly SP switch→C finish→currentNULL→seed/free→force-first dispatch. Это хорошая структура, но instruction execution/stack accesses/reallocation-after-free ещё требуют ARM replay.

Два конкретных предварительных integration edges переданы root для устранения/контрактного решения:

1. Повторный public runtime_init при current=NULL до первого run может сбросить live dormant ownership без release. Init→owned create→init same kernel не должен молча давать success; нужен single-init/fresh-only guard либо explicit complete teardown. Core init тоже требует fresh/no-live-resource precondition.
2. Corrupt free-list handling пока проверяет head/state/tail bounds частично, но не всю цепочку before mutation. selected free_next вне count может быть committed в free_head; delete append использует free_tail без full prevalidation. Это corruption-private-state boundary, а не установленная ошибка на valid API transitions; отказ/terminal policy должен быть явным.

Они не объявлены автоматически исправленными: следующий append должен привязать решение к конкретному source hash и replay. Unimplemented WAIT/mutex/suspend integration остаётся ограничением scope, а не завершением полноценного RTOS.

## Финальный append root: исполнение и закрытие integration edges

Этот раздел добавлен root после независимого review; он не выдаётся за новый независимый review. Предыдущие snapshots, JSON и выводы сохранены как история.

- `firmware/src/task_core.c`: SHA-256 `fe46c20af4f814abcaf788d63268bba28ab7238ca00e0face458e769a8b86d02`.
- `firmware/src/task_runtime.c`: SHA-256 `b575ae8d669228d90e2b4a6fe9610e331cc226b978e69a11e02dcddc100d532a`.
- `firmware/src/task_runtime.S`: SHA-256 `ce5f7802a44bbcf38a815e830f9b3ffbdda363fb9e9a13ea42069df5cc412525`.
- `firmware/src/heap.c`: SHA-256 `e96bd41480685c5f6a623b419e1b794001eb3d261eed883d0231dde4bfdd84f6`.
- `tools/verify_task_runtime.py`: SHA-256 `7e6891921e81a5723081fac2840a88b614e4f20da12e4172d4f86781e7333cff`.

Public runtime init теперь single-use: active_kernel!=NULL отклоняется даже при current=NULL. Реальный ARM fixture проверяет init→owned create→reinit failure с сохранением allocation. Все mutating core paths выполняют full validation до mutation; host harness отдельно проверяет corrupt head/next/tail и отсутствие allocation/free потерь. Unknown state и overlapping stacks отклоняются. Политика core init остаётся fresh/empty precondition, а не teardown API.

Финальный verifier исполнил две собственные ARM/Thumb C-программы в каждой из моделей946/926. Проверены physical bootstrap SP до seed/free, ordinary C returns, terminate/restart, синтетический IRQ deferred dispatch, payload lifetime и баланс allocator scopes. Доказательства: `evidence/task-runtime-final-arm946.json`, `task-runtime-final-arm926.json`. Ни одна target C/runtime функция этого fixture не пропускалась.

Root повторил независимо разработанные guest-only negative controls на финальном fixture/verifier: `evidence/task-runtime-review/runtime_mutation_review_final.json`. Missing SP switch и extra STR после free отвергнуты; намеренно ослабленный monitor пропустил STR. Исторический независимый JSON `runtime_mutation_review.json` не менялся. Эти два контроля относятся к конкретным defects и ARM946 engine, не дают полного memory-safety proof.

Текущий результат и ограничения: [TASK_RUNTIME_IMPLEMENTATION_RU.md](TASK_RUNTIME_IMPLEMENTATION_RU.md). WAIT/mutex/timer/platform/driver completeness и hardware validation остаются вне выполненного scope.
