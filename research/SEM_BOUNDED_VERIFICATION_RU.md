# Ограниченная проверка собственного C-кода: timed semaphore

Обновление: большие full-core CBMC runs остаются прерванными. Позднее завершены две отдельные малые локальные CBMC проверки; их область описана в конце отчёта и не приписывается старым runs.

Дата: 2026-10-17. Этот отчёт относится к собственному переносимому C-коду; он не доказывает исполнения оригинального ARM blocking/resume пути или работы камеры.

## Проверяемая область

В [harness.c](../tools/sem_bounded/harness.c) вызываются неизменённые `heap.c`, `task_core.c`, `ready_queue.c`, `task_context.c`, `ipc.c`, `timer.c`. Нет заглушек create/start/wait/wake/terminate/timer, не подменяется результат функции. Начальные состояния получены через настоящие heap init, task pool init, create, start, IPC init и два semaphore take. До исследования событий обе задачи действительно переходят из READY в WAIT.

Область ограничена двумя задачами, одним семафором maximum3/initialcount0, запросами1..3, первым конечным timeout1..2 и вторым timeout−1/1/2, всеми четырьмя сочетаниями FIFO/priority/bypass. Проверены оба порядка приоритетов задач1/2 и2/1; порядок вызовов take остаётся0→1. Пять последующих событий выбираются из `signal1`, `signal2`, `tick`, `delete`, `terminate0`, `terminate1`. Завершённые задачи не начинают новое ожидание; удалённый объект не создаётся повторно. Все вызовы сериализованы по контракту core. Времена запускаются с0; отдельная timer-проверка включает 64-битный wrap.

Терминацию вызывает абстрактный внешний controller с `current=NULL`. Это допустимый вызов portable core; аппаратный допустимый контекст и фактическое исключение IRQ/FIQ устанавливаются отдельным ARM-аудитом. Настоящее переключение CPU и возврат из wait этим harness не исполняются.

## Полученные результаты

[Санитаризированный полный перебор](../evidence/sem-deep/bounded/native5-final-controls/run.json) прошёл **3 359 232 последовательности /946 465 922 assertions**. Это точное число `4 attrs × 2 priority orders × 3² requests × (2×3) timeouts × 6⁵ events`; каждый вариант исполняет реальные C-функции заново. ASan/UBSan включены с `-fno-sanitize-recover=all`. Исторический перебор с обоими конечными timeout и только порядком приоритетов1/2 прошёл1 119 744 последовательности /312 393 378 assertions; он хранится отдельно и не используется для доказательства расширенной области. Отдельный [перебор длины4](../evidence/sem-deep/bounded/exhaustive4.json) прошёл186624 последовательности.

Проверяются независимые от внутренних validators свойства:

- принятые кредиты signal равны остаточному semaphore count плюс сумме успешных acquisitions; отказ overflow или deleted не меняет count;
- original wait получает не более одного завершения; допустимы success, timeout, deleted, released;
- точная связь active slot ↔ WAIT, точное членство wait/READY/timer queues, count не превышает max;
- после завершения нет timer owner, wait cookie, cancel callback или wait resource;
- terminate даёт DORMANT, остальные завершения READY;
- конечный timeout равен `now+delay+1`; после tick нет просроченного active wait;
- wake сохраняет все19 слов сохранённого continuation frame; terminate, который намеренно создаёт dormant frame, из этой проверки исключён.

Дополнительно вызываются штатные для собственной реализации validators heap/task/ready/IPC/timer. Наличие этих validators не заменяет внешние счётчики и проверки членства.

### Чувствительность и минимальные контрпримеры

Три испорченные копии исходника отвергнуты; рабочие исходники не менялись. [Полный протокол](../evidence/sem-deep/bounded/minimal-controls/run.json) содержит compile commands, хеши, exit codes и stderr.

1. Удалено списание `s->count -= w->request`: оба waiter требуют1, timeout1, один signal1. Нарушается сохранение кредитов уже после первого события.
2. Удалён `+1` из relative timer deadline: timeout1 получает deadline1 вместо2. Нарушение обнаруживается сразу после реального take, до первого события.
3. Отключён timer cancel при detach: те же два waiter, один signal1. Обнаруживается оставшийся таймер завершённого ожидания.

[Перебор длины1](../evidence/sem-deep/bounded/minimal-controls/original.stdout) проходит864 сценария без мутаций. Поэтому counterexamples1/3 минимальны по числу событий в этой harness-области; counterexample2 требует0 событий после постановки ожидания. Это доказательство чувствительности к трём конкретным ошибкам, а не доказательство способности обнаружить любую ошибку.

## CBMC и границы формального вывода

CBMC6.11.0 получен из pinned Homebrew bottle только в `/private/tmp`; глобальные установки и настройки не менялись. [Происхождение и SHA256](../evidence/sem-deep/bounded/tool-provenance.json), [метаданные официального release](../evidence/sem-deep/bounded/cbmc-official-release.json), [метаданные bottle](../evidence/sem-deep/bounded/cbmc-bottle-metadata.json).

**Завершённого CBMC-доказательства полного chain нет.** Пользователь сообщил о перегрузке компьютера; root остановил оставшиеся процессы SIGTERM. [Последний actual-core canonical run](../evidence/sem-deep/bounded/arm32-canonical-bound3-correct-unwind/run.json) и [timer run](../evidence/sem-deep/bounded/timer-arm32-bound5-unsandboxed/run.json) завершились exit15 и помечены terminated/no formal conclusion. Частичные JSON сохранены. Успешный native exhaustive перебор **не следует переименовывать в завершённое CBMC-доказательство**. В момент остановки новые вычисления не запускались; последующие отдельные малые проверки описаны ниже.

Каждый run сохраняет точную команду, source hashes и JSON output. Команды включают unwinding assertions, bounds/pointer/div-by-zero/signed-overflow/pointer-overflow checks. Будущий вывод CBMC считается полученным только после terminal exit0, `VERIFICATION SUCCESSFUL` и отсутствия failed unwinding assertions. Full-core canonical state ограничен FIFO max3/count0, head request2/timeout1, follower request1/forever, priorities1/2, тремя nondet serialized events. Он не равен более широкой области native exhaustive.

В ходе подготовки найдены и исправлены два дефекта процедуры: default-sandbox CBMC run вернул getcwd EINTR (exit6, инфраструктурная ошибка); отдельная проверка generated loop IDs обнаружила устаревший unwind ID после добавления reset-loop в harness. Прогоны с неправильным ID остановлены до вывода; corrected runner проверяет соответствие loop IDs source markers и сохраняет --show-loops. Никакой проходной результат не был объявлен по неверным unwind bounds. Исторические остановленные runs являются журналом экспериментов, не доказательствами.

Отдельный [timer_harness.c](../tools/sem_bounded/timer_harness.c) проверяет actual `timer.c`: два события, finite delays1..2, пять событий cancel0/cancel1/tick, точное время/callback count, FIFO на равном deadline, cancellation, membership и время около wrap64. Эта CBMC проверка также остановлена по просьбе пользователя; незавершённый JSON не является положительным доказательством.

## Воспроизведение

Из корня репозитория:

```sh
python3 open-firmware/tools/sem_bounded/run_exhaustive.py --steps 5 --sanitize --output /private/tmp/m1-sem-exhaustive
python3 open-firmware/tools/sem_bounded/run_cbmc.py --cbmc /path/to/cbmc --steps 4 --output /private/tmp/m1-sem-cbmc
```

`run_exhaustive.py` сохраняет фактическую версию compiler, compile commands и SHA256 всех исследуемых C/header/harness файлов. Runner завершится ошибкой, если оригинал не проходит либо хотя бы одна из заданных мутаций не отвергнута. CBMC runner не ставит depth/complexity pruning, partial loops, suppress unwinding assertions или unsound pointer model.

## Что не установлено этим пакетом

Формальная SAT/SMT проверка остаётся незавершённой. Нет неограниченного доказательства: число задач/объектов/ожиданий/событий и входные диапазоны ограничены. Нет WAIT_SUSPENDED, перезапуска/повторного wait/повторного create, остальных IPC или произвольной порчи памяти. Нет instruction-level interleavings внутри serialized core API. Бесконечный timeout покрыт только для второго вызова take; host ABI64 не эквивалентен ARM ABI32; compiler correctness и emulator correctness здесь не доказываются. Внешняя модель проверяет последствия операций, а совпадение с оригинальной прошивкой требует отдельных factory traces и доказательства происхождения исполняемых байтов.

Аппаратные наблюдения, независимая реконструкция внешним исследователем и воспроизведение pinned-инструментами остаются отдельными уровнями подтверждения. Дополнительный агент внутри нашей команды не является независимым внешним аудитором.

## Последующие малые локальные CBMC proofs

После остановки больших прогонов проверены две существенно меньшие функции-области на actual C, ARM32 ABI, без замены core functions:

- [relative_harness.c](../tools/sem_bounded/relative_harness.c): свежая очередь/один event, все signed32 delay и все uint64 initial now. Реальные init/event_init/after/validate; проверяется rejection ниже−1, infinite без insertion, конечный deadline modulo64=`now+delay+1` и exact membership.
- [arithmetic_harness.c](../tools/sem_bounded/arithmetic_harness.c): реальный sem_init/give на пустой waiter queue. Все valid maximum/count и uint32 signal inputs; rejection и overflow без mutation, credit conservation и bound. Применены ровно prerequisites context_valid; полная kernel initialization не доказывается этой projection.

Оба runs завершились exit0/cProverStatus success, все properties SUCCESS, unwinding assertions включены. [Relative result](../evidence/sem-deep/bounded/small-relative-guarded/run.json), [arithmetic result](../evidence/sem-deep/bounded/small-arithmetic-guarded/run.json) связывают hashes/commands с JSON results. Runs были последовательными, nice19/duty20%, CPU soft4/hard5sec, wall30sec, sampledRSS160MiB guard; реальные elapsed менее1sec и3sec, sampledRSS около14/23MiB.

Эти завершённые локальные proofs **не** превращают прерванную symbolic проверку двух waiter/cancellation graph в успешную. Полный конечный actual-C сценарный набор подтверждён отдельным исчерпывающим native перебором. Оба вида свидетельств сохраняются с разными пределами вывода.
