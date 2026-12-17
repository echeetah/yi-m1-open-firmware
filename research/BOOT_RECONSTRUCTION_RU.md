# Первый открытый ARM-компонент и уточнённая цепочка запуска

> Обновление: [собственный диспетчер и новая актуальная сборка](DISPATCH_IMPLEMENTATION_RU.md). Указанные ниже прежние сборки и их SHA относятся к зафиксированному предыдущему этапу; новые проверки выполнены отдельно.

> Продолжение: [TCM/MPU реализованы, добавлены компоненты ядра и полный model-based CP15 replay](PLATFORM_KERNEL_PROGRESS_RU.md). Ниже сохранён результат предыдущего этапа, когда TCM/MPU ещё пропускались. Три undefined symbols и43 теста описывают именно ту сборку.

17 октября 2026. Продолжение [проверки распаковки и REA](PROGRESS_AUDIT_RU.md). Цель всей работы остаётся полной открытой прошивкой; этот этап закрывает часть её начальной загрузки и уточняет обязательные зависимости.

**Получен собственный freestanding ARM-компонент настройки стеков и подготовки памяти. Его скомпилированный код совпадает со штатным startup по проверяемому результату RAM, режиму CPU и банковым SP в контролируемой эмуляции. TCM/MPU и ядро ещё не реализованы в компоненте. Загрузки открытой прошивки на камере не было.**

## Реализованный исходный код

- [`firmware/src/reset.S`](../firmware/src/reset.S): шесть банковых стеков FIQ/IRQ/SVC/ABT/UND/SYS и передача управления.
- [`firmware/src/boot_memory.c`](../firmware/src/boot_memory.c): обнуление диапазона, штатная проба первых 32 байт BSS и запись двух границ области ядра.
- [`firmware/src/boot_stage.c`](../firmware/src/boot_stage.c): порядок TCM → MPU → подготовка RAM. Перед переходом к ядру восстановлен SYS SP: C-frame не оставляется на границе handoff.
- [`firmware/include/m1_boot.h`](../firmware/include/m1_boot.h): явно описанные адреса и интерфейсы платформенных зависимостей.

Это собственная реализация восстановленного поведения; она не вызывает закрытые адреса прошивки. Для её сборки заводской binary не нужен. Код покрывается MIT-лицензией проекта. ARMv5TE — выбранный набор инструкций, а не утверждение о точной модели CPU камеры.

В реальном relocatable `m1-boot-component.o` остаются **ровно три undefined symbol**: `m1_tcm_prepare`, `m1_mpu_prepare`, `m1_kernel_entry`. Сборка проверяет их точное множество, поэтому незаметный вызов libc или подмена платформенных драйверов заглушками не пройдут. Возвратные hooks и точка остановки подключаются только к отдельному `emulator-fixture.elf`. Этот fixture не является загрузочным образом камеры.

Сборка:

```sh
python3 open-firmware/tools/build_boot_component.py --output /tmp/m1-boot-new
```

Требуется существующий GNU ARM cross-toolchain. В выполненной проверке: GCC16.1.0, Binutils2.46.1. Build JSON сохраняет команды, SHA исходников, объектов и emulator fixture. Существующий output-каталог не перезаписывается.

## Независимый контракт и проверка исполнением

Контракт сначала восстановлен локальным Capstone по corrected `.text`, затем сопоставлен с исходной **несжатой** `.secinfo`; детали — [startup_contract.md](startup_contract.md). REA/Ghidra независимо подтверждает startup и zero-range, Evidence IDs:

- `ev_50a50e7fefd6a3712d6f21e9f15a551c55948e1fff35ad16a8b3714435fc220e` — startup;
- `ev_6a4ae7c3b40c781b98d44aa7242283fe36cf9dfe772ab497c93f451459c8ee95` — штатный zero-range.

Псевдокод startup объединяет tail-переход к ядру и содержит предупреждения об indirect jump. Поэтому порядок инструкций, границы и literal values берутся также непосредственно из байтов. Декомпиляторный временный `pcVar1` не выдаётся за исходную переменную/намерение автора.

Сравнение выполнено в [Unicorn2.1.4](https://github.com/unicorn-engine/unicorn), инструменте эмуляции CPU-инструкций. Два варианта процессорной модели — ARM946 и ARM926 — проверены отдельно, поскольку настоящий MIDR камеры не получен. Проход теста на обоих не устанавливает CPU model и не проверяет CP15-конфигурацию камеры.

В каждой модели проведены:

- **11 reset-сценариев:** вся BSS грязная; вся нулевая; первые 32 байта нулевые, хвост грязный; по одному ненулевому слову в каждой из восьми позиций пробы.
- **15 zero-range сценариев:** длины0/1/2/3/4/7/31/32/33/255/256/257/511/513/1024. По16 защитных байт до и после каждого диапазона должны сохраниться.
- **Отрицательный контроль:** старый dump на том же грязном BSS не достигает границы ядра и завершается `UC_ERR_INSN_INVALID` на `0x20e0`. Это результат эмуляции выбранных CPU, не наблюдение аппаратного падения камеры.

Итого **52 положительных сценария** в двух CPU-моделях, плюс два отрицательных контроля. Все положительные сценарии прошли. В каждом reset-case обе реализации дают одинаковые проверенные BSS hash, arena words, CPSR low byte `0xdf` и все шесть банковых SP. Другие регистры, промежуточные stack contents и порядок отдельных RAM bus writes не объявляются идентичными.

Фактические результаты: `evidence/boot-component-arm946-replay.json` и `boot-component-arm926-replay.json`. Они сохраняют SHA исполняемых bytes, verifier и native Unicorn library, выбранную модель, пропущенные адреса и состояния. В отличие от статического анализа, здесь ARM-инструкции действительно исполнены **в host emulator**, поэтому статус — **проверено эмулятором**, а не «проверено на камере».

Вызов проверки:

```sh
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_boot_component.py --build /tmp/m1-boot-new --output /tmp/m1-replay-946.json --cpu-model 946
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/tools/verify_boot_component.py --build /tmp/m1-boot-new --output /tmp/m1-replay-926.json --cpu-model 926
```

Optional dependencies закреплены в `requirements-emulation.txt`. В этой сессии Unicorn установлен только в отдельный временный каталог; системный Python не изменялся. На этом macOS JIT в Codex sandbox завершал процесс ещё при `mem_map`; разрешённый локальный запуск вне sandbox прошёл сначала однокомандный smoke test, затем всю проверку. Сетевого или физического доступа к камере эмулятор не получает.

### Что намеренно не входит в доказательство эмуляции

Штатные вызовы `0x24c8` (TCM) и `0x2420` (MPU) перехвачены и возвращены через LR. В собственном fixture аналогично пропущены `m1_tcm_prepare` и `m1_mpu_prepare`. Оба выполнения останавливаются **до** настоящего kernel entry. Следовательно, тест не доказывает работу cache/TCM/MPU, аппаратную адресацию, IRQ, RTOS или жизнеспособность всей загрузки. Код декодирован программной моделью, и её hardware-equivalence по-прежнему не измерена.

Проба первых32 байт воспроизведена именно как проверяемое штатное поведение. Для будущего самостоятельного cold-start образа политика очистки собственной BSS должна определяться его linker/runtime contract; нельзя принимать эту vendor-эвристику за доказательство, что вся остальная RAM уже нулевая.

## Анализ с правильными виртуальными адресами

Добавлен `m1fw analysis-elf`. Он создаёт **производный ELF для анализа** с семью точными initialized mappings: `.vector`, `.itcm`, `.secinfo`, `.syscall`, `.text`, `.rodata`, `.data`. Это позволяет одновременно разрешать references на низкий код, `.rodata` и высокую `.data` без многогигабайтного искусственного raw-файла.

```sh
PYTHONPATH=open-firmware/tools python3 -m m1fw analysis-elf research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin --decoder sequential --output /tmp/m1-analysis.elf
```

BSS/неизвестные области не заполняются выдуманными байтами. ELF permissions отражают выбранные роли секций и не доказывают MPU-права камеры. Исходный firmware не является ELF; новый носитель имеет отдельную provenance. Его header, program/section tables и точные SHA sections проверены независимым GNU `readelf` и тестами. REA сообщил те же семь RAM mappings, но его самостоятельный режим полной проверки ELF loader помечен `unsupported`: это наблюдения импорта, а не успешно выполненная встроенная verification.

Анализ через MCP сохранён в `evidence/main-analysis/`: dossiers, экспорт9 Evidence, snapshot и mapping observations. Значение `authority=shipped-artifact` в REA описывает **импортированный производный ELF**; цепь происхождения к заводскому container задаётся отдельным JSON и не превращает модель в hardware capture.

Обнаружена и отклонена неоднозначность выбора REA: `analyze_function(0x4df4)` не нашёл procedure; `procedure_pseudo_code(0x4df4)` применил документированный fallback к **file offset**, разрешив его как VMA`0x6400`, procedure`0x63f0`. Этот результат не использован как доказательство first dispatch. Сохранены и ошибка, и rejected selection. Сам first dispatch подтверждён Capstone по правильным байтам. При numeric selectors нужно проверять возвращённый адрес, а не доверять только успешному ответу инструмента.

## Что уточнено в RTOS и USB

[Трасса ядра](rtos_bootstrap.md) связывает восстановленную подготовку RAM со следующими стадиями:

`0x5304 → pre-init → 15 object initializers → initial task → first dispatch 0x4df4 → 0x52f0 → создание app 0xdbac → subsystem creation`.

Восстановлены pool из500 TCB, 32 ready queues, internal dormant state8 и saved context span`0x4c`. Найдены 34 **статических** места создания задач; некоторые условные, активация всех ещё не прослежена. Старые имена «μITRON4», «cre_tsk» и «scheduler0x198980» требуют поправок: точная RTOS/version неизвестна, creator принимает один pointer и выдаёт ID, а198980 выполняет несколько bootstrap стадий до dispatch. Исходные TRON specifications используются для сравнения ABI, не как доказательство идентичности ядра.

[UVC-аудит](uvc_corrected_audit.md) подтверждает внутренний queued request `{completion_callback, selector}`. Selector2 выбирает application state3 и затем backend mode8 при прохождении штатных gates. Прежний ABI с bare`r1=2` неверен. Два найденных BLE-area caller посылают selector0; доступный stock HTTP/BLE/SDK carrier для2 не установлен.

Существуют UVC descriptors и class-control handlers; factory templates описывают MJPEG320×240, около30fps, Bulk IN`0x81` и Interrupt IN`0x83`. Это данные и управляющий путь, а не записанный USB-video stream. Функция`0x30c580`, прежде названная UVC frame sender, связана с mode4/Mass Storage. Настоящий producer и video payload framing остаются открытым исследованием.

## Готовность полной открытой прошивки

| Требование исходной цели | Доказательство готовности | Состояние сейчас |
|---|---|---|
| Достоверные байты и layout | Container/ZIP identity + аппаратный decode/readback | Программная модель и структуры проверены; hardware readback отсутствует |
| Открытая ранняя загрузка | Собственный ARM-код проходит handoff на целевом железе | Stack/RAM компонент сравнен в эмуляторе; TCM/MPU/kernel dependencies открыты |
| Открытое ядро и IPC | Scheduling/context/IRQ/timeout tests + target execution | Контракты bootstrap восстановлены, независимая реализация ещё нужна |
| Открытые драйверы | Инициализация и обмен каждого устройства подтверждены | USB control-plane частично разобран; storage/sensor/ISP/lens/display/radio требуют продолжения |
| Полезное приложение камеры | Управление/захват/запись/USB работают на target | Самостоятельное открытое приложение не реализовано |
| Сборка и поставка | Воспроизводимый полный image и проверенный recovery | Собирается relocatable компонент; полный image и recovery отсутствуют |

Общий набор теперь проходит **43 unit/integration tests**; ARM replay проверяется отдельным явным запуском и не скрывается внутри skipped test. Новый компонент и отчёты приближают исходную цель, но таблица выше не позволяет объявить её достигнутой. Следующий этап должен реализовать и проверить конкретные платформенные/ядровые зависимости, продолжая разбор реальных драйверов.
