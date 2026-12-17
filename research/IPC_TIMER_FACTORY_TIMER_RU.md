# Software timers: заводской контракт, собственная реализация и исполнение

Дата: 17 октября 2026. **Проверено офлайн исполнение исходных ARM-инструкций; на камере не проверено.**

Источник — исправленная последовательная модель `.text`, VMA `0x2000`, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Это условная модель распаковки, согласованная с дескрипторами исходного контейнера; RAM capture камеры по-прежнему отсутствует. Она не заменяется старым повреждённым JS-дампом.

## Что теперь доказано исполнением

[Проверяющий скрипт](../tools/verify_factory_timers.py) исполняет заводские процедуры в Unicorn на моделях ARM946 и ARM926: [44 случая ARM946](../evidence/ipc-timers/factory-timers/arm946.json), [44 случая ARM926](../evidence/ipc-timers/factory-timers/arm926.json). В JSON сохранены идентичность текста и проверяющего скрипта, адреса исполненных инструкций, число инструкций, содержимое очередей, аргументы callback, tick, CPSR и глубина вложенности в callback. [Дизассемблер](../evidence/ipc-timers/factory-timers/disassembly.txt) ограничен реально нужными окнами.

**Ни одна заводская helper-функция не пропускается.** Python hooks только наблюдают входы callback и адреса инструкций. Scheduler dispatch не исполняется: его условия не выполнены из-за I/F mask либо nesting, а не заменены фиктивным успехом. Callback-тела являются явно указанными тестовыми ARM-процедурами: `bx lr` и процедура, которая реально вызывает заводской `0x4148` для повторной постановки своего события. Код драйвера MMIO и полный IRQ entry в этих 88 случаях не исполняются.

| Адрес | Установленный контракт |
|---|---|
| `0x40FC` | Вставка intrusive event в очередь `0xC15CA5BC`, deadline64 в `+8/+12`. Равные deadlines обходятся, поэтому сохраняется FIFO. Сравнение использует знак модульной 64-битной разности; произвольный абсолютный диапазон больше половины шкалы не получает обещания полного порядка. |
| `0x4148` | `event, signed32 relative, callback, argument`. Callback/argument записываются в `+16/+20`. `relative == -1` делает self-linked detached event; deadline не обновляется. Иначе deadline = `(now + sign_extend(relative) + 1) mod 2^64`. Сам lower-level helper не отвергает `relative < -1`. Это не доказательство допустимости отрицательных значений в публичном RTOS API. |
| `0x4188` | Другой helper: relative32 расширяется нулями, затем прибавляются now64 и 1. В частности `0xFFFFFFFF` здесь означает прибавление `2^32`, а не forever. |
| `0x41B4` | Абсолютный deadline из `r1/r2`, callback из `r3`, argument из пятого stack argument. Валидация half-range здесь не обнаружена и не исполняется. |
| `0x41C8` | Сначала software `now64` в `0xC15CA5B4` увеличивается на 1 с переносом. Затем due nodes удаляются из соседних links и вызывается callback(argument). Очередь перечитывается после каждого callback. Собственные links удалённого node остаются старыми: это не явный флаг активности. |
| `0x4DB8` | Реально вызывает mask helper `0x5384`, увеличивает nesting `0xC14DE434`, вызывает tick, уменьшает nesting, восстанавливает I/F через `0x5394`. |
| `0x3CF0` | Реальный wait-release отменяет embedded timer event в TCB `+0x4C` посредством обновления links. В проверенном случае `WAIT_SUSPENDED=6` становится `SUSPENDED=4`; result pointer из TCB `+0x38` получает 0. Ветка READY insertion не выбирается. Это отмена timer в конкретном wait-release пути, а не доказательство универсального standalone timer-delete API. |

Покрытие включает 28 signed-relative случаев при now `0`, `100`, `0xFFFFFFFF`, `UINT64_MAX`, значения relative `INT32_MIN,-2,-1,0,1,10,INT32_MAX`; четыре очереди с одинаковыми и разными deadlines возле границ low32, signed64 и полного uint64; шесть unsigned-relative случаев; четыре наблюдения absolute helper; пять последовательных реальных callback-rearm через wrapper; отмену embedded event до expiry. При relative0 callback происходит после одного вызова tick, при relative1 — после двух. Full64 wrap и carry из low32 воспроизведены.

Absolute boundary cases специально сохраняют наблюдения без широкого API-обещания. Например, при initial now0 абсолютный deadline `2^63` после одного tick остаётся в очереди; deadline99 при now100 срабатывает после следующего tick. Это не лицензия безоговорочно сортировать любую пару arbitrary uint64 deadlines.

## Собственный timer module

[m1_timer.h](../firmware/include/m1_timer.h) и [timer.c](../firmware/src/timer.c) написаны независимо и имеют собственные структуры/ABI. Нет заимствованного vendor кода, аллокатора, MMIO или аппаратной настройки частоты. Caller обязан сериализовать операции и обеспечить живую, неподвижную, раздельную память очереди/событий; C-валидатор не может доказать валидность произвольного dangling/unmapped pointer.

Реализованы queue/event initialization, проверка структуры, signed-relative after, absolute at, cancel и один tick. Свойства совпадения с подтверждённым низкоуровневым контрактом: after = now+delay+1, −1 detached; FIFO равных deadline; wrap64; unlink перед callback; возможность callback отменить соседа или поставить себя заново на следующий tick. NULL callback удаляет событие без вызова функции.

Собственные намеренные правила:

- delay меньше −1 возвращает ошибку, хотя factory lower-level helper его вычисляет;
- абсолютный deadline принимается от now до now+INT64_MAX включительно; past и неоднозначная половина шкалы отвергаются;
- во время callback deadline==now отвергается, `after(0)` даёт следующий tick; рекурсивный tick отвергается;
- активное событие нельзя вставить повторно; cancel неактивного инициализированного события идемпотентен;
- явный owner и self-links после удаления исключают зависимость от stale links factory;
- максимум 1024 queued events и 1024 expiry operations за tick — наши пределы защиты от повреждений/бесконечного callback-loop, не восстановленные заводские настройки;
- periodic API отдельно не заявляется: повторная постановка `after(period-1)` даёт period software ticks при period>=1. Проверено повторение `after(0)` четыре раза. Настенные миллисекунды зависят от источника аппаратного tick.

[Host test](../tests/timer_host.c) проверяет 12 000 операций по независимой array/FIFO модели, wrap64, cancellation/rearm callbacks, duplicate insertion, half-range/input bounds, corrupt count, forged owner без membership и заполнение/expiry 1024 событий. [ASan/UBSan результат](../evidence/ipc-timers/factory-timers/timer-host.json) и [команды/идентичность исходников](../evidence/ipc-timers/factory-timers/manifest.json) сохранены. Этот native host test сам по себе не является ARM/Thumb task-dispatch доказательством; интеграционные доказательства собственного kernel runtime должны читаться отдельно.

### Исполнение собственного C на ARM и differential replay

[verify_own_timers.py](../tools/verify_own_timers.py) отдельно компилирует неизменённый `timer.c` для ARMv5TE и связывает его с маленькой тестовой C fixture. [build.json](../evidence/ipc-timers/own-timers/build/build.json) сохраняет точные compile/link commands, compiler version, исходники/SHA, ELF/SHA, symbol map и RX/RW load segments. Неопределённых символов нет; исходных factory bytes в собственном ELF нет.

Получены **26 совпавших differential traces на ARM946 и 26 на ARM926**: [ARM946](../evidence/ipc-timers/own-timers/arm946.json), [ARM926](../evidence/ipc-timers/own-timers/arm926.json), [manifest](../evidence/ipc-timers/own-timers/manifest.json). Собственные callback — реальные скомпилированные ARM C-функции: они записывают trace в RAM, наблюдают now/count/processing и ставят свой event заново через настоящий `m1_timer_after`. Ни одного hook для замены собственного callback/helper нет.

20 relative случаев сравнивают собственный и factory deadlines/expiry при now0,100,`0xFFFFFFFF`,`UINT64_MAX` и delay−1,0,1,10,INT32_MAX. Четыре очереди подтверждают идентичный FIFO callback order и carry/wrap32/64, включая signed64 boundary. Пятишаговый self-rearm сравнивает tick/deadlines/callback count; test argument нормализован явно: factory node pointer против собственного tag1. Последний trace сравнивает отмену до expiry: заводской реальный wait-release embedded event против собственного generic cancel.

Сравниваются нормализованные наблюдаемые effects, **не бинарный ABI структур**: собственные owner/links/processing являются нашим дизайном. Эти standalone ARM proofs не включают task switch, hardware IRQ/controller/timer registers; интеграционная C task/IRQ проверка проводится отдельно.

Воспроизведение factory execution:

```sh
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_factory_timers.py --cpu-model 946 --output /tmp/factory-timer-arm946.json
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_factory_timers.py --cpu-model 926 --output /tmp/factory-timer-arm926.json
```

`open('x')` намеренно запрещает перезапись результата. На данном macOS Unicorn JIT требует запуска вне restricted sandbox; это разрешение локального исполнения эмулятора, без обращения к камере и сети.

## Что не установлено

Software counter не является аппаратным счётчиком. Ранее восстановленная настройка рекламирует timer source12MHz и деление на1000, что поддерживает **номинальный tick1ms при условии указанного clock/register behavior**, а не измеренный период. В этом этапе не проверены MMIO clear/reload/count semantics, coalesced/lost ticks, аппаратный jitter, stop/restart периферии, nested hardware IRQ, real-time accuracy, полный alarm/cyclic API, связь с wall-clock adjustment, task wait semantics всех IPC и уничтожение всех типов ресурсов. Эти вопросы нельзя закрыть только успешными software timer тестами. Полная открытая прошивка по-прежнему требует driver/board/boot/application реализации и испытаний на камере.
