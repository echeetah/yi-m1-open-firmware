# Реальная реализация CP15, компоненты ядра и проверка upstream

> Обновление: [собственный диспетчер и новая актуальная сборка](DISPATCH_IMPLEMENTATION_RU.md). Указанные ниже прежние сборки и их SHA относятся к зафиксированному предыдущему этапу; новые проверки выполнены отдельно.

17 октября 2026. Продолжение [первого ARM-компонента](BOOT_RECONSTRUCTION_RU.md). Камера сейчас недоступна по ответу владельца; все новые результаты получены офлайн.

**Продвижение к открытой прошивке теперь включает собственный TCM/MPU backend, компоненты контекста и обычных ready queues. Скомпилированные CP15-процедуры и начальный кадр задачи сравнены со штатными инструкциями в контролируемой ARM-модели. Полной реализации ядра, драйверов и приложения камеры пока нет; аппаратная совместимость не проверена.**

## Что действительно реализовано

[`platform_cp15.S`](../firmware/src/platform_cp15.S) заменяет две прежние незакрытые зависимости `m1_tcm_prepare` и `m1_mpu_prepare` собственными ARMv5TE routines. Выполняется вся установленная последовательность: IRQ/FIQ masking, временные protection regions, чтение TCM size register, DTCM clear, ITCM load-mode copy, cache-index commands, конечные regions/permissions/cache masks и восстановление масок.

Размеры TCM/cache динамические. Код не вызывает vendor addresses, не содержит vendor byte arrays и не фиксирует модель процессора или объём RAM. Отдельно сохранено поведение register-shift для TCM size codes0..2: расчётный размер 0, но штатный do/while выполняет один блок 32 байта. Это верность наблюдаемому алгоритму, не утверждение о допустимости таких аппаратных encodings.

[`task_context.c`](../firmware/src/task_context.c) и [`ready_queue.c`](../firmware/src/ready_queue.c) — собственные freestanding C-компоненты. Первый заполняет пять установленных слов 76-byte frame, сохраняя 14 неизвестных. Второй реализует обычные FIFO-очереди 32 приоритетов, bitmap, операции membership и проверку инвариантов. Приоритетный kernel-lock путь и полноценный scheduler сюда не включены.

Сборщик теперь включает эти модули в relocatable `m1-boot-component.o`. Проверка `nm -u` допускает ровно `m1_kernel_entry`: скрытых libc или vendor calls нет. Это характеристика **данного ограниченного объекта**, а не свидетельство, что до полной камеры осталась одна небольшая функция. Реальный kernel entry должен запустить отсутствующие OS/driver/application components. Emulator fixture по-прежнему предоставляет только test stop вместо ядра.

## Проверка настоящих процедур CP15

[`verify_cp15_backend.py`](../tools/verify_cp15_backend.py) запускает и штатные процедуры уточнённой `.text`, и собственный скомпилированный backend. В отличие от предыдущего RAM-only теста, **TCM/MPU функции не пропускаются**. Все исполняемые MRC/MCR p15 перехватываются явной моделью [`cp15_model.py`](../tools/cp15_model.py).

Синтетические inputs задают TCM/cache encodings и начальный control register. MRC после MCR читает обновлённое значение. ITCM имеет отдельный write sink, отличный от исходного backing RAM: при load mode reads идут из RAM, writes попадают в shadow ITCM. DTCM заполнена ненулевыми bytes до начала, граница защищена canary. Cache operations записываются упорядоченным ledger; настоящий cache, pipeline/coherency, MPU permission enforcement, DDR и шины не моделируются. Такое устройство load mode сопоставлено с [первичным ARM946E-S TRM](https://documentation-service.arm.com/static/5e8e3ee588295d1e18d3aa82), но CPU камеры этим не идентифицирован.

Проверены 6 наборов inputs, каждый в трёх сценариях: отдельный TCM init, отдельный MPU init, полный reset до границы ядра. Два ARM instruction models —946 и 926 — дают **36 положительных сценариев**. Они сравнивают:

- точный ordered trace всех CP15 reads/writes и их values;
- конечные register values, восемь regions, permissions`0x633363`, masks`0x12`;
- все записанные bytes DTCM/ITCM, сохранность backing RAM и DTCM end canary;
- сохранение callee-saved registers и SP на границах отдельных процедур;
- восстановление входных IRQ/FIQ masks и mode;
- 8-byte SP alignment при выполняемых BL собственного кода;
- итоговые BSS и arena bounds при полном reset.

TCM size pairs проверены 3/3,4/5,5/4,6/6,0/0,1/2; cache codes0,1,2,3,5. Это явное ограничение набора, а не проверка всех аппаратных размеров. Cache-index sequence независимо сверена с четырьмя upper-index группами и шагом 32.

В каждой CPU-модели выполнен отрицательный контроль: только в локальном guest buffer значение mask instruction изменено`0x12→0x10`. Процедура успешно возвращается, но verifier обнаруживает отличающиеся trace/register values. Поэтому успешный результат не получается автоматически для любого исполняемого backend. Source/object/firmware файлы этой мутацией не менялись.

Итоговые файлы: `evidence/platform-final-arm946.json`, `platform-final-arm926.json`. Они привязаны к `evidence/platform-kernel-final-build/build.json`, SHA fixture и исходников. После изменения исходников verifier отвергает старую сборку.

```sh
python3 open-firmware/tools/build_boot_component.py --output /tmp/m1-platform-new
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_cp15_backend.py --build /tmp/m1-platform-new --output /tmp/m1-platform-946.json --cpu-model 946
```

JIT требует локального запуска с подходящими правами; камера или сеть ему не нужны. В этой сессии запуск прошёл вне ограниченного Codex sandbox. Предыдущие два запуска с избыточными hooks на всём factory image были явно остановлены после диагностики накладных расходов; они не считаются пройденными проверками. В итоговом запуске выравнивание проверяется у собственного кода, а все CP15-операции сравниваются у обоих guests.

### Независимая REA/Ghidra сверка

Через MCP отдельно проанализировано точное окно `.text [0x2000,0x6000)`, SHA`ba4c79df3b0ceaf6891a0fcf642240a0a7e8b9ff99118a54ce278c91fd4dcced`. Сохранены:

- MPU Evidence `ev_1f7b150464b19aa9072395d5d149aec3974b62ba98feba2726bd457220c067b8`;
- TCM `ev_dff4464e0c8a6d579e645dce14b6c6464d64a4570f82e712fabac6c492429b93`;
- cache loop `ev_556e4330324371a03044b96db6c1b440e62af5f1bc342ac61e16f364042d2920`.

Dossiers, bundle3 Evidence и snapshot находятся в `evidence/cp15-rea/`. Ghidra использует общий ARM-language; его guessed signatures и return expressions не считаются настоящим ABI. Правила IRQ/FIQ restore установлены инструкциями MSR/MRS и replay, а не псевдокодом возвращаемого `int`.

## Кадр задачи: сравнение 76 байт, не только структуры C

[`verify_task_context.py`](../tools/verify_task_context.py) сравнивает настоящий compiled `m1_context_seed` с исполнением factory`0x3940` и `0x312c`. Второй вызов пропускает `0x39b0` — ready insertion — явно и только для изоляции frame-byte contract. Сама задача не запускается и scheduler не выполняется.

В каждой из двух ARM-моделей 8 вариантов entry/startarg/exinf дают **16 положительных сравнений**: все 76 bytes совпадают,14 неопределённых слов сохраняются, пять известных получают установленные значения. Значения entry являются тестовыми данными для frame seed; их достижимость/исполнимость не заявляется. Результаты: `evidence/task-context-final-arm946.json`, `task-context-final-arm926.json`.

Уточнено имя поля`+0x30`: оно временно загружается в IP и записывается в RAM`0xC15CB6D8`, затем финальный IP берётся из`+0x44`. В собственном header оно названо`context_mode`, отдельно от user SP/LR и `restore_r12`. Сопоставление с T-Kernel источниками поддерживает интерпретацию taskmode, но основное byte/flow доказательство не зависит от имени. Layout и маска известных слов`0x51003` сохранены.

Host tests ready queues включают 20 000 операций против независимой array/timestamp model. Kernel harness выполнил 127 040 проверок. Это покрывает обычные очереди и кадр, но не IRQ-concurrency, blocked/wait transitions, special kernel-lock scheduling или выполнение задач.

## Таймер и IRQ: появились конкретные зависимости

[IRQ_TIMER_CONTRACT.md](IRQ_TIMER_CONTRACT.md) прослеживает:

`raw vector0x18 → 0x5074 → primary wrapper0x4ecc → secondary handler0x5490 → channel0 callback0x4db8 → software tick0x41c8`.

Есть две IRQ tables и отдельная timer-channel table. Controller slot4 не равен timer channel0. `0x55b0` настраивает канал таймера; registration IRQ выполняется другим путём`0x5c50→0x51c8`.

Установлены native controller/timer accesses по`0x22800000`/`0x22810000`, control word`0x002ee050`, start-write1 по`0x22810008` и complement-write pending mask по`0x22810084`. Нельзя заменять его generic W1C routine без доказательства. Смысл отдельных control bits и аппаратный clear/reload требуют matched documentation или измерения.

Advertised timer clock12 000 000 делится на 1000, получается reload12 000. Вместе с инкрементом software64-bit counter это поддерживает **предполагаемый номинальный 1ms tick**; точная длительность не измерена и CPU clock не определён. Относительный timeout в нижнем слое задаёт deadline`now+n+1`, `−1` означает infinite wait.

Исправленные IRQ bytes меняют frame и unconditional dispatch по сравнению со старым dump. Open IRQ trampoline ещё нужен; простой C-call secondary handler не воспроизводит banked exception ABI.

## Поиск открытого исходного ядра

[Официальный каталог TRON](https://www.tron.org/source-code-download/) публикует исходники T-Kernel2 и μT-Kernel3. Для сравнения скачаны отдельные upstream checkouts, закреплённые commit SHA. Они не включены в MIT-код проекта и сохраняют собственную лицензию.

- [Сравнение generic kernel fingerprints](TKERNEL_UPSTREAM_MATCH_RU.md).
- [Сопоставление ARM ABI и требования порта](TKERNEL_ARM_PORT_RU.md).

Сопоставлены **14 групп признаков**, а оригинальный upstream-код bit helpers прошёл **596 сравнений** со штатными инструкциями. Повторный запуск сохранён в `evidence/tkernel-upstream/root-verification.log`. Результат следует читать как source-family investigation, а не объявление найденного точного source tree. T-Kernel2 EM1D имеет 76-byte frame, но другой порядок SPSR/IP/PC, SWI-based dispatch, MMU-specific paths и другие TCB offsets. Более поздний μT-Kernel3 ближе по lean single-stack/user-buffer mechanisms, flat errors и специфическому byte bit-search алгоритму. Однако packet attributes, TCB/context layout и timer width различаются; выбранный μT3 source позднее firmware release. Прямой transplant не обоснован.

Это полезный путь к полной открытой реализации: можно опираться на проверенный upstream family code после выбора лицензии/версии и переноса CPU/IRQ/timer части. Все несовпадения должны сохраняться в mapping, иначе открытая замена опять будет строиться на недостоверной информации.

## Что остаётся для исходной цели

| Область | Текущее доказательство | Незакрытая работа |
|---|---|---|
| Factory decode | Независимые codecs, форматы, startup/IRQ consistency | Hardware RAM/decoder oracle |
| TCM/MPU | Собственный backend, ordered model comparison | Реальные CPU/TCM/cache values, hardware coherency/permissions |
| RTOS | Frame/ordinary queues и upstream fingerprints | Полный kernel, allocator, dispatcher, IPC/waits, kernel-lock path |
| IRQ/timer | Двухуровневая цепь, native MMIO sequence | Open exception trampoline, matched peripheral semantics, real tick trace |
| Drivers/application | Статические subsystem/USB contracts | Sensor/ISP/storage/lens/display/radio и самостоятельное приложение |
| Full firmware | Собираемые собственные объекты | Полный image, target execution, восстановление и проверка полезных функций |

Итоговый общий набор: **49 tests passed**. Отдельно — **36 CP15-проверок**, **16 frame-byte проверок**, **2 mutation controls**, **596 сравнений upstream-алгоритмов** и 14 ограниченных групп признаков родства ядра. Эти числа не являются процентом готовности камеры и не доказывают полную реализацию RTOS. Цель остаётся активной; недоступность камеры ограничивает аппаратное подтверждение, но не исчерпывает офлайн-разбор и разработку.
