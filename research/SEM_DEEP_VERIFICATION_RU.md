# Углублённая офлайн-проверка timed semaphore YI M1

17 октября 2026. Узкая область: две ожидающие задачи, один семафор и его таймеры, штатные signal/timeout/delete/terminate, переключение CPU и возврат из wait. Камера не использовалась. Это отдельное доказательство механизма, а не оценка готовности всей прошивки.

## Первичные данные и достоверность байтов

Оригинальный ZIP, его firmware member и отдельный `firmware.bin` перепроверены от исходных байтов. Firmware SHA-256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`; выбранная decoded `.text` SHA `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. [Проверка происхождения](SEM_INPUT_PROVENANCE_RU.md) связывает envelope bounds/SUM, 55 linked secinfo records, compressed ranges, decoded hashes и происхождение ключевых instruction bytes вплоть до compressed token и ultimate literal offsets.

Три программных декодера совпали по всем трём секциям. Дополнительное наблюдение: при cursor0xfee эти потоки не читают незаписанных ячеек словаря, поэтому их начальное содержимое не влияет на эти outputs. Это не доказывает все настройки/семантику silicon decoder. Ортогональные структурные проверки усиливают выбранную software-модель, но аппаратный RAM oracle отсутствует. VMA−0x2000 — **decoded offset**, не линейный offset внутри сжатого firmware.

## Сквозное исполнение и достижимость

[`sem_factory_harness.c`](../tests/sem_factory_harness.c) содержит одну тестовую C-программу с двумя kernel bindings. В factory сборке она вызывает исходные адреса create2EAC/start312C/wait198EEC/signal198D64/delete198CB8/terminate33E0. В own сборке тот же task body вызывает собственный API через явные adapters. Это supplied application, не приложение камеры. Original bytes не линкуются в own image и не заменяются hooks в factory image.

Factory начальное состояние получено настоящими initializer3894/198B78, semaphore create198BBC, task create/start, timer module54EC и timer initialization4074. Никакие WAIT TCB, werсd pointer, saved frames или ready queues вручную не создаются. Platform RAM/BSS, raw initialized `.data`, доступность external stacks и CPU bank setup остаются внешними предусловиями. Все три task stacks caller-owned, поэтому lifetime исследуется без освобождения этих external buffers.

Исполнена цепочка `public wait → 3F54 → removal READY/registration timer+object → 4E18 → другая задача → signal либо original IRQ5074/4ECC/5490/4DB8/41C8 → READY → dispatcher → тот же public wait return`. Для каждого возвращающегося вызова проверяется прежний task SP. Terminated wait намеренно не возвращается; новая incarnation стартует с entry и другим argument. После terminate/restart время продвигается за старый deadline, проверяются отсутствие старого callback и пустая timer queue.

Шесть сценариев общей программы:

| Сценарий | Исход | Смысл |
|---|---|---|
| signal до срока | A/B success, остаток0 | Head request2 и follower1 обслужены из трёх кредитов |
| expiry head | A timeout−50, B success, остаток0 | Head fairness и release-hook rescan расходуют накопленный1 |
| delete | A/B deleted−51, остаточный count1 | Нет выдачи success во время object deletion |
| terminate head, restart, два tick | Старый A не возвращается, B success, новый A входит с entry | Отмена membership/timer и сохранение lifecycle |
| signal после expiry | A остаётся timeout, B success, остаток2 | Поздний signal не завершает старый wait повторно |
| signal на tick перед expiry | A/B success, следующий tick не вызывает stale timeout | Два разрешённых порядка около границы срока |

Доказательства: `evidence/sem-deep/verified-{factory,own}-{946,926}.json`; полные instruction-boundary/write journals в соседних `*-traces/*.json.gz`. После изменения harness создавались новые outputs; candidate и wrong-seed результаты сохранены отдельно. Итоговое сравнение нормализует адреса, object/task layouts и internal ABI; не объявляет bitwise-equivalence всех registers или всех syscall inputs.

[Сравнение общей программы](../evidence/sem-deep/shared-comparison.json) подтвердило все12 пар. В raw own reports универсальный producer сохранил старое generic поле scope/factory_identity; фактический режим однозначно задают own status, case.own, own_core и отсутствие original executed addresses. Это неточность метаданных, не свидетельство загрузки factory code в own ELF. Raw records не переписаны; нормализованный отчёт явно исправляет интерпретацию.

## Точки фиксации, завершение и IRQ

Нужно различать регистрацию pending wait, логическое завершение ожидания и фактический возврат CPU в caller.

| Точка оригинала | Проверяемое значение |
|---|---|
| `3FE0` перед возвратом из enqueue | Регистрация WAIT, object links и timer завершена; acquire ещё не завершён |
| `198E10` / `198ED4` | Записано списание ресурса при обычном grant / release-hook grant |
| `198E24` | Все эффекты одного signal завершены перед его возможным dispatch |
| `3E18` / `424C` | Timeout cleanup завершён / весь due-event drain одного tick завершён |
| `198D18` | Delete drain закончен, object ID уже0 |
| `3498` | Termination cleanup и dormant frame закончены |
| Сохранённый caller return_PC | Настоящий возврат из wait с проверенным прежним SP и результатом |

Оригинал будит задачу через3CF0 **до** записи уменьшенного count. Поэтому промежуточное READY+старый count не является stable atomic state. В выбранных путях эти записи находятся под I/F masks; waiter не может исполнить user code между ними. Модель сравнивается в явно названных стабильных границах. Одну раннюю state write нельзя выдать за завершение всей операции.

[`sem_trace_contract.py`](../tools/sem_trace_contract.py) восстанавливает память из old/new write journals, проверяет masks для общих счётчиков/очередей, сопоставляет каждый такой checkpoint с конкретным переходом конечной модели и отдельно проверяет сохранность paused frames до Resume либо terminate. Инструкции имеют raw bytes, VMA, decoded offset, ARM/Thumb mode и section identity. Mutant модели без release-rescan должен расходиться с настоящей termination trace.

Общий dispatch save содержит участок, где IRQ уже разрешены при software guard1. Он не объявляется атомарным. Отдельная проверка внедряет original IRQ с нулевым pending timer на каждой из12 достигнутых границ `4E3C..4E68`; она должна вернуть точные registers/SP/LR/CPSR/current/next/depth/guard и затем завершить исходный scenario. Это проверка сохранения partial context, а не всех вариантов прихода нового timer event. Отсутствие IRQ внутри masked queue mutations и допущение atomic Tick drain проверяются отдельно по masks и реальным callbacks.

Все24 отдельные проверки этих границ на946/926 завершились: `evidence/sem-deep/single-probes/<CPU>-<PC>/result.json`. Batch попытка остановлена CPU limit и не используется как положительный итог. Один historical926 guard не смог отправить group signal; короткий verifier завершился, последующий ps не обнаружил survivor. Этот guard не считается подтвердившим duty limit. После direct-child preflight остальные проверки выполнены ограничителем; ошибочные/остановленные outputs сохранены отдельно.

FIQ не синтезируется как произвольный handler. По коду и трассам установлены I/F masks; корректность любого внешнего FIQ handler этим не доказывается. Номинальное1ms время не измерялось; IRQ и MMIO delivery являются явной моделью.

## Конечная модель и ограниченная проверка C

[TLA+/TLC и независимый Python BFS](SEM_MODEL_CHECK_RU.md) проверили439056 состояний/1171608 переходов в16 конфигурациях. Границы опубликованы: две задачи, max3, attrs0..3, priorities1..2, request1..3, один wait на задачу, timeout−1/1/2, clock0..3, принятые signal credits≤4. Проверены девять инвариантов; три намеренные ошибки отвергнуты.

Модель разрешает больше вариантов scheduling, чем конкретная C-программа. Это overapproximation safety-контракта, а не доказательство достижимости каждого абстрактного Resume на данном priority dispatcher. Сквозные factory traces подтверждают конкретные достижимые пути. Post-return exit и restart уже terminated incarnation, которая не начинает новый wait, исключены из projection; это явно записано в checker.

[Bounded actual-C проверка](SEM_BOUNDED_VERIFICATION_RU.md) перебрала3 359 232 последовательности длины5 с946 465 922 assertions под ASan/UBSan. Это полный конечный перебор **объявленной harness области**, а не миллионы независимых программ. Checked properties включают conservation, once-only completion, exact memberships, cleanup references, deadline и сохранность19framewords. Native ABI64 не выдаётся за ARM execution.

Большие CBMC full-chain runs прерваны из-за нагрузки и не имеют formal conclusion. Дополнительно завершены две небольшие ARM32 CBMC проверки **на действительных C-функциях**, с unwinding assertions и pointer/bounds/arithmetic checks: all signed32 relative delays + all uint64 initial clocks для одного свежего event; все допустимые counts/maxima и uint32 signal inputs для свежего семафора без waiters. Эти локальные proofs не покрывают весь cancellation graph и не заменяют полный native bounded перебор.

Контроли: three model mutants; three actual-C mutants (lost credit, ранний timeout, retained timer); расхождение no-rescan модели с реальной original trace; wrong timer-binding seed. Проверки показывают чувствительность к названным дефектам, не обещают обнаружение любого дефекта.

## Найденное, опровергнутое, неизвестное

**Подтверждено в объявленных офлайн-пределах:** происхождение software-decoded bytes; получение исследуемых TCB/WAIT через actual APIs; полный blocking/resume; два порядка signal/expiry; delete/terminate/head-rescan; masks на queue mutations; сохранность paused context; конечные model invariants и bounded actual-C properties.

**Опровергнуто:** подозрение на неверную старую карту timer MMIO. Я первоначально передал5AAC указатели со сдвигом4байта. Полное выполнение54EC установило правильные аргументы и подтвердило старый контракт. [История и отрицательный контроль](SEM_TIMER_BINDING_ERRATA_RU.md). Это дефект подготовки теста, не прошивки. Первоначальная интерпретация отозвана, raw exploration files сохранены.

**Не установлено:** silicon decode equivalence, реальная идентичность/конфигурация CPU/SoC только из выбора emulator profile, физическая частота tick, аппаратный pending/clear semantics, произвольная nested IRQ/FIQ нагрузка, все syscall inputs, неограниченные executions, полная binary/API compatibility или готовность загрузить открытую прошивку.

Сознательные own differences: собственные structures/IDs adapters; полная инициализация19initialframewords вместо только пяти известных vendor seed words; явные membership/cancel cookies; stricter pointer/size/context preconditions; собственные bootstrap-before-reseed semantics; internal canceled result при terminate не является возвращаемым factory wait result; half-range absolute timer policy. В выбранной цепочке сравниваются наблюдаемые wait outcomes/count/order/lifetime, а не скрытые layout bytes.

## Независимое подтверждение и минимальный hardware план

Когда камера станет доступна, отдельно согласовать способ наблюдения и восстановления. Этот этап ничего не отправляет на устройство и не предполагает доступность JTAG.

1. Сравнить immutable исследуемые `.text` bytes после штатной распаковки с моделью; зафиксировать точный момент/адрес и исключить последующие patches/cache aliases. Сырые SHA/ZИP сами по себе этого не устанавливают.
2. На stock firmware получить наблюдения именно двух порядков signal/timeout, deletion и head termination: до/после queue/count/result/frame и подтверждённый возврат caller. Любые breakpoints/инструментирование могут влиять на scheduling; оценить это явно.
3. Измерить реальное timer period и pending/ACK поведение независимым временным источником/прибором, если доступен наблюдаемый сигнал. Не выводить CPU clock из константы12МГц.
4. Передать пакет стороннему исследователю для слепой реконструкции из оригинального update. Наши дополнительные агенты и разные Unicorn profiles не считаются независимым внешним подтверждением.

Результаты офлайн достаточны только для сформулированного условного software-контракта. Аппаратные пункты остаются планом, не условием скрытого разрешения на запись камеры.

## Ресурсы, воспроизведение и завершение

После предупреждения пользователя все тяжёлые процессы остановлены. Последующие runs — по одному процессу, nice19, duty20%, CPU/wall limits и sampled RSS guard160MiB. RSS guard дискретный, не OS hard quota. Большие прерванные full-core CBMC runs не перезапускались.

`tools/run_resource_guard.py` и `tools/sem_bounded/run_small_proof.py` сохраняют реальные команды/limits/exit/elapsed/peak sampled RSS. Replay outputs не перезаписываются. Для внешнего воспроизведения нужны original update, pinned dependencies и новые output paths. [Инструкция пакета](../evidence/sem-deep/REPRODUCE.md), [inventory архива](../evidence/sem-deep/package-manifest.json) и [requirement-by-requirement audit](../evidence/sem-deep/final-goal-audit.json) являются заключительными gates. Решение о завершении принимается по проверенному audit, а не по числу зелёных тестов.
