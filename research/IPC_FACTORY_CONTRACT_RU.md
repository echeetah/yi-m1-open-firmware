# IPC factory: подтверждённые контракты и границы

Дата: 17 октября 2026. Только офлайн. Камера, SD и настройки не использовались. Это контракт наблюдаемых инструкций для независимой реализации, а не восстановленные исходники или доказательство полной совместимости ОС.

## Первичные данные и воспроизведение

Источник — исправленная software-модель `derived/factory-sequential`, `.text` VMA `0x2000`, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`; `.rodata` VMA `0x43f800`, SHA `128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea`; `.data` VMA `0xc09b0000`, SHA `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4`. Скрипт отказывается работать с иной идентичностью. Эквивалентность распаковки устройству остаётся непроверенной на аппаратуре.

```sh
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_factory_ipc.py --cpu-model 946 --output open-firmware/evidence/ipc-timers/factory-ipc/arm946.json
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_factory_ipc.py --cpu-model 926 --output open-firmware/evidence/ipc-timers/factory-ipc/arm926.json
```

Результат: **46 сценариев на ARM946 и 46 на ARM926, все проходят**. [Манифест](../evidence/ipc-timers/factory-ipc/contract.json), [ARM946](../evidence/ipc-timers/factory-ipc/arm946.json), [ARM926](../evidence/ipc-timers/factory-ipc/arm926.json). В JSON каждого сценария сохранены входы, фактические результаты вызовов, число инструкций и множество исполненных адресов. У void/internal функций поле `result` содержит сырой r0, без обещания смысла return value.

[Дизассемблирование](../evidence/ipc-timers/factory-ipc/disassembly.txt) и [инструкции с literal references](../evidence/ipc-timers/factory-ipc/executed-instructions.json) содержат объединение **1078 действительно исполненных ARM-инструкций**, с bytes, VMA и decoded offset. Literal pools не выдаются за исполненный код. Это результат Capstone над фактическими bytes и адресами из CPU traces; исходные функции в REA независимо анализирует основная задача.

**В эмуляторе не заменена, не пропущена и не пропатчена ни одна factory-функция.** Реально исполняются initializer, критические секции, ready/wait/timer helpers, signal/set/send и poll API. RAM, TCB priorities, указатели current/next, пакеты объектов и начальное время заданы тестом. TCB выбирается из factory free queue в подготовке модели, затем используется настоящее ready insertion. Стек и context frame задач не исполняются: blocking проверяется непосредственно через внутренний GCB entry `3F54`, а не через полный switch/resume публичного wait API. Попытка неожиданно попасть в dispatcher `4E18/4DF4` или fail-stop `53AC` останавливает проверку с ошибкой. Это явно ограниченный CPU proof, не полный factory RTOS boot.

## Имена функций подтверждены поведением

Имена ниже — реконструкция, не vendor symbols. `.text` decoded offset равен `VMA−0x2000`.

| Объект | Init | Create | Delete | Signal / set / send | Wait / receive | Дополнительно |
|---|---:|---:|---:|---:|---:|---:|
| Semaphore | `198B78` | `198BBC` | `198CB8` | `198D64` | `198EEC` | release hook `198EE4`, priority hook `198E70` |
| Event flag | `19564C` | `195690` | `195760` | `19580C` | `1959D4` | explicit mask clear `195928`, priority hook `1959BC` |
| Mailbox | `1996D8` | `19971C` | `1997E8` | `199894` | `1999C4` | priority hook `1999AC` |

Control blocks имеют общий prefix: next/previous `+0/+4`, object ID `+8`, exinf `+0C`, attributes `+10`. Semaphore: count `+14`, maximum `+18`, stride `1C`, IDs 1..500. Flag: pattern `+14`, stride `18`, IDs 1..300. Mailbox: message head `+14`, tail `+18`, stride `1C`, IDs 1..150. Эти layout/limits подтверждаются initializer и ID lookup ARM, но не обязаны быть ABI собственного ядра.

Положительный ID создаётся из free-list slot. Raw ошибки: invalid attribute `−11`, parameter `−17`, ID `−18`, context `−25`, slots exhausted `−34`, object state `−41`, object absent `−42`, semaphore overflow `−43`, timeout/poll `−50`, deleted `−51`. Не все перечисленные error paths входят в 92 CPU-сценария: attr/ID/slot границы дополнительно видны статически; trace JSON позволяет отличить проверенные пути.

## Общая очередь ожидания и таймер

`3F54(gcb, timeout)` сначала пишет `−50` по `current->wercd`. При timeout=0 сразу возвращается: task остаётся READY, timer/object очередь не добавляется. Иначе сохраняет object ID в TCB+2C, вызывает `3E1C`, затем вставляет TCB в object queue.

`3E1C`: READY1 удаляется из ready queue настоящим `3A14` и становится WAIT2; SUSPEND4 становится WAIT_SUSPEND6. Timer event встроен в TCB+4C. Timeout `−1` получает self-links и не попадает в timer queue. Для конечного timeout используется `4148`: deadline64 = now64 + signed(timeout) + 1. Непосредственные helper callers не обязаны повторять проверки публичного API.

Object attr bit1 задаёт task-priority ordering: меньший zero-based priority раньше; одинаковый priority — FIFO. Без bit1 — обычный FIFO. `3F54` использует строгое `bhi` для позиции вставки; `3FE4` переставляет существующий waiter после смены priority. В CPU proof реально проверено первоначальное FIFO/priority ordering с равными приоритетами; public priority-change API и динамическая перестановка ещё не проверены.

`3CF0` success: отменяет timer links, снимает object queue links, WAIT2 делает READY через `39B0`, WAIT_SUSPEND6 переводит в SUSPEND4, пишет result0. `3D54` error release дополнительно вызывает WSPEC release hook и записывает заданный error. `3DCC` timeout callback снимает object links, меняет state и вызывает hook, **не перезаписывает заранее выставленный `−50`**. `3ECC` deletion снимает оба вида links и будит с `−51`.

На CPU исполнены success wake, timer cancellation, finite timeout через **настоящие два вызова software tick `41C8`**, `3DCC`, semaphore release hook и object delete. Например now=100, timeout1 => deadline102: tick101 ещё WAIT, tick102 — READY с−50. Это доказывает software queue/time arithmetic; hardware ISR, частота и полная task resume здесь не проверялись. WAIT_SUSPEND ветви установлены статически, CPU-сценарии используют WAIT2.

## Semaphore

Create packet prefix: exinf, attr, initial signed count, signed maximum. Attr допустимы `0x3`; initial≥0, max>0, initial≤max. Бит `0x1` — task-priority ordering, `0x2` — count bypass (`TA_CNT` по сопоставлению upstream).

Wait принимает count>0, count≤max, timeout≥−1. Public wait требует dispatchable context: dispatch-disabled0, independent nesting≤0, current nonNULL, оба CPSR mask I/F сброшены; иначе−25. Полный список допустимых processor modes из этого gate не следует. Для immediate take без bypass caller должен быть первым с учётом очереди. При priority ordering **новая задача с приоритетом строго выше head может получить count немедленно**, даже при существующей очереди; равный/ниже priority ждёт. С bypass наличие head не мешает immediate take.

Signal требует count>0. До какого-либо wake сравнивает count с `maximum−current_count`; overflow−43, без частичного изменения. После добавления count:

- Без bypass просматривает от head, будит удовлетворяемых, вычитает их запросы; останавливается на первом неподходящем head.
- С bypass пропускает waiter с большим запросом и может удовлетворить следующих.

**Удаление/timeout/termination waiter нельзя подменять одним unlink.** Factory release hook `198EE4→198E70(tcb,−1)` при отсутствии bypass повторно просматривает head и расходует уже доступные counts на следующих. С bypass hook сразу возвращается. CPU-контрпример: head просит4, second2, count0; signal2 оставляет обоих; signal4 вызывает−43 (max5), никого не будит; истечение head будит second с0 и расходует count2. Этот случай передан реализации и независимому reviewer как обязательный cleanup contract.

## Event flag

Attr mask `0x9`: task-priority bit1, multiple waiters bit8. Без bit8 попытка второго wait возвращает−41 **до проверки текущего pattern**, даже для poll. Mask ожидания должен быть ненулевой. Mode разрешает только `0x31`:

| Mode bit | Наблюдаемое поведение |
|---|---|
| `0x1` | OR: `(pattern & requested) != 0`; без bit — AND equality |
| `0x20` | После success удалить requested bits: `pattern &= ~requested` |
| `0x10` | После success очистить весь pattern |

Ожидающему возвращается **полный pattern до очистки**, а не только пересечение. При обоих clear bits `0x30` итог0: сначала BITCLR, затем CLRall; set-wake может закончить scan сразу, если после BITCLR уже0. Set сначала делает OR, затем просматривает waiters в порядке очереди; очистка первым waiter может оставить следующих заблокированными. CPU проверяет все восемь valid modes ×3 сочетания pattern/mask, wake двух waiters и single-wait rejection.

Функция explicit clear `195928(id, mask)` делает **`pattern &= mask`**. Это keep-mask, не «стереть переданные биты». Например set9|6=>15, clear(mask5)=>5. Независимое API может иметь другое имя, но не должно молча менять этот контракт.

## Mailbox и владение памятью

Attr mask `0x3`: task-priority bit1 относится к receiver queue; message-priority bit2 относится к сообщениям. Сообщения intrusive: первое слово — next, при priority mode signed priority лежит+4 и должен быть>0. Сообщения вставляются по возрастанию priority, равные — FIFO. Без message-priority — FIFO.

Если receiver ждёт, send записывает исходный pointer по его output pointer и будит success; message queue не используется. Иначе send меняет links в самих сообщениях; receive извлекает исходный pointer. В просмотренных send/receive/delete путях нет allocator/free и копирования payload. В CPU proof у queued messages bytes+4..+15 сохраняются; при direct handoff сохраняются **все16 bytes**, timer снимается. Не заявляется знание произвольного размера vendor payload: проверены поля/образцы, а инструкции передают pointer.

Caller обязан удерживать storage сообщения, пока оно queued/передано receiver. Автоматическое владение payload, защита повторного enqueue одного pointer, проверка NULL/доступности pointer и безопасная очистка caller messages при mailbox delete в просмотренном коде не установлены. Собственная защита от double enqueue является усилением, а не обнаруженной factory гарантией. Delete не должен самовольно освобождать caller message storage; для собственного API нужно явно определить возврат/отмену queued messages.

## Сопоставление с первичным upstream

Официальные pinned sources μTKernel3 commit `3a838a7e44bdf28f33d401f2b9202bde424047f1`: [semaphore.c](https://github.com/tron-forum/mtkernel_3/blob/3a838a7e44bdf28f33d401f2b9202bde424047f1/kernel/tkernel/semaphore.c), [eventflag.c](https://github.com/tron-forum/mtkernel_3/blob/3a838a7e44bdf28f33d401f2b9202bde424047f1/kernel/tkernel/eventflag.c), [mailbox.c](https://github.com/tron-forum/mtkernel_3/blob/3a838a7e44bdf28f33d401f2b9202bde424047f1/kernel/tkernel/mailbox.c), [wait.c](https://github.com/tron-forum/mtkernel_3/blob/3a838a7e44bdf28f33d401f2b9202bde424047f1/kernel/tkernel/wait.c). Их локальные SHA записаны в contract.json; source только прочитан в `/private/tmp`, не импортирован в собственное firmware.

Совпадают unusual details: overflow before wake, bypass/head fairness, semaphore release-hook rescan, flag keep-mask clear, snapshot before waiter clear, both clear bits order, stable intrusive priority mailbox, wait timeout preset−50 и delete−51. Это усиливает уже установленное происхождение семейства. **Exact fork/version/config не установлены:** factory timer64 и собственные layouts расходятся с текущим micro upstream; нельзя объявлять literal upstream port доказанным.

## Что этим этапом ещё не доказано

Ограниченный IPC набор не включает message buffers/rendezvous, mutex priority inheritance/ceiling, variable/fixed memory pools, event/task sleep/wakeup semantics, public priority change, suspend/resume при WAIT и полную ABI compatibility. Core transitions и C runtime integration собственного ядра проверяются отдельными тестами основной задачи. Эта factory проверка не доказывает timer MMIO, реальную длительность tick, долговременную конкурентность IRQ/FIQ, корректность vendor contexts на silicon, доступность всех драйверов или возможность загрузить полностью открытый образ в камеру.
