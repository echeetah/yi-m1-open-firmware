# Собственные компоненты контекста и ready queues

> Дополнительная проверка: [скомпилированный frame seed сравнен со штатными инструкциями на16 сценариях](PLATFORM_KERNEL_PROGRESS_RU.md). Поле`+0x30` в header уточнено как `context_mode`, bytes/offsets сохранены. Это transient IP → RAM state, а не окончательный r12.

Дата: 17 октября 2026. Статус: реализованы два ограниченных C-компонента и host-проверки; полноценного RTOS, переключения CPU или запуска на камере здесь нет.

## Что создано

- `firmware/include/m1_context.h` и `firmware/src/task_context.c`: собственная структура сохранённого ARM-кадра и заполнение пяти установленных начальных слов.
- `firmware/include/m1_ready_queue.h` и `firmware/src/ready_queue.c`: собственные intrusive FIFO-очереди для 32 приоритетов, bitmap, insert/remove/peek/pop и проверка инвариантов.
- `tests/kernel_components_host.c` и `tests/test_kernel_components.py`: проверка byte contract, независимая модель очередей и freestanding ARMv5TE compilation.

Исходники имеют SPDX MIT, не вызывают vendor-функций, не включают vendor binary и не требуют libc. Это воспроизводимая реализация наблюдённых ограниченных механизмов. Семейство и точная версия исходного ядра по этим механизмам не устанавливаются.

## Первичный вход и воспроизведение

```sh
python3 open-firmware/evidence/kernel-components/reproduce.py
python3 -m unittest discover -s open-firmware/tests -p test_kernel_components.py -v
```

Источник — `derived/factory-sequential/text.decompressed`, 4 445 304 байта, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Модель декодирования `sequential-zero-ring-v1`; эквивалентность аппаратному декодеру остаётся **не подтверждённой**. Воспроизведение отказывается от другого SHA. Приведённые offsets относятся к распакованному `.text`: `file_offset = VMA − 0x2000`; это не offsets сжатого контейнера и не IPL-адреса.

`evidence/kernel-components/disassembly.txt` содержит raw bytes и Capstone-decoding пяти явно выбранных диапазонов. `contract.json` сохраняет исходный SHA, точные opcode anchors, смещения и границы. `host_result.json` содержит три полных 76-байтных кадра, маску определённых слов и счётчики проверок. `verification.log` сохраняет результат тестов. Эти файлы являются локальными воспроизводимыми доказательствами; они не обозначаются MCP REA Evidence.

Дополнительная независимая Ghidra-проверка родительской задачи: `evidence/main-analysis/rea-task-context.json`, успешный Evidence ID `ev_21174f38365975cb0edf42f9ffe2c4204aa3353f415ccae7ea6e42a660cc2256`; `rea-task-start.json`, ID `ev_7375e3de00f46c618cfe3b9211a27ac1a87160fa4f8d7e84e8863be7313ea11e`. Здесь вывод о расположении кадра проверен также напрямую по инструкциям, без опоры только на decompiler.

## Контракт кадра

`0x3984`, decoded offset `0x1984`, bytes `4c1041e2`: `SUB r1,r1,#0x4c`. r1 перед этим загружен из TCB+0x6C; новое значение записывается по TCB+0x70 в `0x39A8`. Поэтому размер начального сохранённого кадра — 76 байт, расположен непосредственно ниже stack top.

| Смещение | Назначение при restore | Начальное значение / доказательство |
|---:|---|---|
| `0x00` | r0 | start argument; `0x31CC`, offset `0x11CC`, `00a080e5` |
| `0x04` | r1 | exinf из TCB+0x0C; `0x31D0`, offset `0x11D0`, `041080e5` |
| `0x08..0x2C` | r2..r11 | неизвестно; просмотренный create/start путь не задаёт |
| `0x30` | r12 первой групповой загрузки | 0; `0x3998`, offset `0x1998`, `30c081e5` |
| `0x34` | r13 user-bank transfer | неизвестно |
| `0x38` | r14 user-bank transfer | неизвестно |
| `0x3C` | LR текущего SVC-bank | неизвестно |
| `0x40` | CPSR через SPSR | `0x13` для ARM entry, `0x33` для entry с bit0=1; `0x398C..0x399C` |
| `0x44` | окончательный r12 | **неизвестно**; не спутать с `0x30` |
| `0x48` | PC | entry & ~1; `0x39A0..0x39A4`, offset `0x19A4`, `482081e5` |

Restore `0x4EA0`, offset `0x2EA0`, `ff7fdde8`: `LDM sp,{r0..r14}^`. Затем `0x4EA8` передвигает SP на `0x3C`; `0x4EB4` загружает LR, `0x4EB8` — scratch IP, `0x4EBC` переносит его в SPSR, а `0x4EC0`, offset `0x2EC0`, `0090fde8`, выполняет `LDM sp!,{ip,pc}^`. Перед этим `0x4EAC..0x4EB0` сохраняют промежуточный r12 из `+0x30` по RAM `0xC15CB6D8` (literal VMA `0x50E0`, file offset `0x30E0`, bytes `d8b65cc1`); смысл этого RAM-state здесь не установлен. Последняя загрузка перезаписывает r12 словом `+0x44`. SP после всей последовательности равен исходному stack top. Вход с CPSR=0x13/0x33 означает SVC mode; слова user r13/r14 не означают установку SVC SP/LR.

`m1_context_seed(frame, entry, start_argument, extended_information)` пишет ровно слова 0, 1, 12, 16, 18, маска `0x51003`. Остальные 14 слов сохраняют байты caller-owned storage. Структура имеет compile-time assertions размера и четырёх последних offsets. Она не формирует неизвестный exit trampoline, не придумывает LR и не проверяет executable mapping. Перед будущим исполнением аппаратный runtime обязан отдельно определить политику остальных регистров и trampoline; сохранение исходных неизвестных байтов — контракт исследования, а не безопасный готовый запуск задачи.

Функция снимает только bit0 entry, как бинарный код. Вектор entry=`0x52F2` специально подтверждает отсутствие выдуманного выравнивания до 4 байт. Это не означает, что такой адрес допустим для аппаратного ARM-исполнения.

## Обычные ready queues

`0x39C0` читает zero-based priority из TCB+0x22. `0x39C8` вычисляет адрес head через `priority << 3`; `0x39CC..0x39E4` записывают новый узел после старого tail. Из этих связей следует FIFO для одинакового приоритета. `0x39FC..0x3A0C` сравнивают новый приоритет с текущим минимумом через signed LT: меньший численный приоритет выбран раньше. Внешняя task-creation проверяет 1..32 и сохраняет priority−1; API нашего компонента явно принимает **0..31**.

| Правило | Первичные инструкции |
|---|---|
| FIFO tail insertion | `0x39D4` (`030084e8`), `0x39DC` (`004081e5`), `0x39E4` (`044080e5`) |
| Bitmap byte = priority/8 | `0x53E0..0x53E8`, для неотрицательного priority |
| Bitmap bit = 1 << (priority & 7) | `0x53EC..0x53F4` |
| Установка бита | `0x53FC`, offset `0x33FC`, `010080a1` ORR; затем STRB |
| Снятие бита | `0x53D0`, offset `0x33D0`, `0100c0a1` BIC; затем STRB |
| Снятие только после опустошения ordinary queue | `0x3A58..0x3A74` |
| Следующий минимум / empty sentinel 32 | `0x3A78..0x3AA0` |

Bitmap в собственном API — четыре байта с младшими приоритетами в первом байте. `m1_ready_bitmap()` собирает uint32 явно, без зависимости от native endian reinterpretation. Bit0 соответствует приоритету0, bit31 — приоритету31. При пустоте `highest_priority()` возвращает32, `peek()` — NULL, `pop()` — EMPTY с NULL-output.

Наши структуры portable, их pointer size и поля owner/count не являются vendor TCB ABI. `owner` обеспечивает проверку повторного enqueue, удаления из чужой очереди и повторного удаления. После успешного удаления узел detached: owner/links=NULL. Для живой очереди нельзя менять priority/links снаружи; queue init разрешён для свежей/пустой очереди, node init — для свежего/detached узла. IRQ/lock serialization должен предоставить будущий caller.

Ограничения относительно vendor scheduler существенны. `0x39F4..0x39F8` обрабатывают flags bit1 и preferred pointer state+0x10C. `0x3A4C..0x3A68` имеют особый путь flags bit0. Наш компонент моделирует ordinary путь с обоими этими битами=0, без preferred-task режима, detached shortcuts, TCB state transitions и переключения CPU. В пределах этого пути bitmap/minimum/FIFO согласованы с просмотренными инструкциями.

Helper `0x5408` требует осторожности: в ненулевом байте цикл `0x5448..0x5458` сдвигает восьмибитную маску до совпадения. Если в байте есть только биты ниже начальной маски, mask может стать0 без выхода. Штатный просмотренный caller `0x3A90` вызывает helper после удаления текущего минимума: ниже start установленных битов быть не должно. Мы не переносим этот helper как универсальный scan; собственный поиск проходит все32 бита от0 и выбирает минимум, сохраняя требуемое ordinary поведение. Не утверждается обнаружение реального runtime зависания vendor.

## Результат проверки и следующий предел

Два Python tests прошли. Host harness выполнил **127 040 assertions**, включая 20 000 детерминированных insert/remove/pop операций для64 узлов против независимого array/timestamp oracle. Проверяются FIFO, минимум, bitmap, count, reciprocity, owner, detach, ошибки duplicate/wrong queue/not queued, промежуточное снятие узлов, overflow и ограниченные повреждения инвариантов при валидных указателях. C-инвариант checker не является проверкой произвольных повреждённых адресов памяти.

Три кадра ARM/Thumb/ARM-bit1 проверены целиком по независимому Python byte expectation; poison-паттерн показывает сохранение неизвестных14слов. Оба C source собираются `arm-none-eabi-gcc -march=armv5te -marm -std=c11 -ffreestanding -fno-builtin -Os -Wall -Wextra -Werror`; `arm-none-eabi-nm -u` пуст для каждого object. Это подтверждает отсутствие скрытых libc/vendor symbol dependencies у этих objects. Доказательством CPU identity или запуска на устройстве такой compile check не является.

Для исполнения остаются архитектурный dispatcher, IRQ/tick и critical sections, lifecycle/TCB policy, stack initialization/trampoline и проверенные адресные/аппаратные контракты. Эти два компонента дают собственный проверяемый строительный материал для полного open firmware, не подменяя незакрытые зависимости.
