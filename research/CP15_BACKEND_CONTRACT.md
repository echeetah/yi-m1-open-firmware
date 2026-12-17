# Собственный CP15 backend: contract и границы проверки

> Интеграция завершена основным аудитором: [36 differential CP15 scenarios и16 frame checks](PLATFORM_KERNEL_PROGRESS_RU.md). В текущем build TCM/MPU implementations связаны с reset; kernel entry остаётся незакрытой зависимостью. Разделы ниже фиксируют отдельную source-реализацию и её контракт.

Дата: 2026-10-17. Source: `open-firmware/firmware/src/platform_cp15.S`, лицензия MIT. Это собственная assembly-реализация установленной семантики startup; в ней нет вызовов по vendor firmware addresses, встроенных vendor byte arrays или привязки к определённому CPU ID. Экспортируются ровно две функции: `m1_tcm_prepare(void)`, `m1_mpu_prepare(void)`.

Источник семантики: уточнённая sequential-модель factory `.text` SHA `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`; процедуры VMA `0x24c8`, `0x2420`, `0x27a8`, `0x27c0`, `0x2bf0`, `0x5384`, `0x5394`. Полное восстановление изложено в `startup_contract.md`. Эта модель согласуется с исходной несжатой `.secinfo`, но не подтверждена аппаратным RAM capture.

## Сборка отдельного объекта

```sh
arm-none-eabi-gcc -march=armv5te -marm -mabi=aapcs -ffreestanding \
  -Wall -Wextra -c open-firmware/firmware/src/platform_cp15.S \
  -o open-firmware/evidence/cp15-source/platform_cp15.o
```

Сборка выполнена успешно, diagnostics отсутствуют. Версия компилятора, ELF attributes, object disassembly и SHA source/object: `open-firmware/evidence/cp15-source/`. Существующие build scripts, headers и hooks не изменялись. Запись CP15 выполнена только как source instructions в объекте; на камере этот backend не запускался.

## 1. ABI и собственные helpers

Обе функции рассчитаны на привилегированный ARM state и входной SP, выровненный на8 байт согласно AAPCS. Начальные banked stacks устанавливает отдельный reset component.

- `m1_tcm_prepare`: frame40 байт, сохраняет r4-r11, r12 и lr.
- `m1_mpu_prepare`: frame8 байт, сохраняет r4 и lr; остальные callee-saved не изменяет.
- Внутренний `m1_tcm_initial_regions`: frame8 байт.
- На каждом BL сохраняется8-byte SP alignment, включая вложенные вызовы.
- r4-r11 и SP восстановлены; r0-r3,r12 и flags являются caller-clobbered, кроме r12, дополнительно сохранённого внешним TCM frame.

Внутренние локальные symbols: `m1_irq_lock`, `m1_irq_restore`, `m1_disable_regions_and_caches`, `m1_tcm_initial_regions`, `m1_cache_clean_invalidate_indices` и loop labels. В symbol table они не экспортируются глобально.

IRQ helper устанавливает mask bits`0xc0` и возвращает прежний CPSR. Restore меняет только эти mask bits, сохраняя текущий mode и прочие control bits. Он **не восстанавливает первоначальные arithmetic flags**, как и исследуемая процедура. Вложения cache-maintenance lock/restore сохраняют уже заблокированное внешним TCM вызовом состояние.

## 2. Аппаратные значения, которые должен предоставлять replay

Все CP15 transfers используют p15,opcode1=0. Backend читает:

| Register tuple `(CRn,CRm,opcode2)` | Значение |
|---|---|
| `(c1,c0,0)` | Текущий control register; последующие MRC должны видеть предшествующие MCR |
| `(c0,c0,2)` | TCM size register; ITCM code bits6..9, DTCM code bits18..21 |
| `(c0,c0,1)` | Cache-type register; maintenance loop использует bits18..21 |

Ни одного MIDR read и проверки конкретного CPU нет. ARMv5TE — target instruction set; действительная модель камеры остаётся вопросом аппаратного подтверждения. Backend предполагает именно наблюдаемый ARM946-подобный CP15 region/TCM contract, а не универсальные CP15 semantics любого ARM core.

## 3. Точный порядок TCM events

Машиночитаемый ledger: `evidence/cp15-source/expected_events.json`. Это **ожидаемый семантический порядок**, а не аппаратная запись. `C` ниже — последнее значение control register.

1. Outer IRQ/FIQ lock.
2. MRC control; MCR control=`C & ~0x50000`.
3. MRC control; MCR control=`C & ~0x1005`.
4. MCR regions0..7=`[0x3f,0x37,0,0,0,0,0,0]`.
5. MCR extended D/I permissions=`0x33`,`0x33`.
6. MCR D-cache mask=`0x0a`,I-cache mask=`0x1e`,buffer mask=`0x0a`.
7. MRC control; MCR control=`C | 0x1005`.
8. MCR `(c7,c5,0)=0`, затем `(c7,c6,0)=0`.
9. MRC TCM size register.
10. MCR ITCM region `(c9,c1,1)=itcm_code<<1`.
11. MCR DTCM region `(c9,c1,0)=0x28000000|(dtcm_code<<1)`.
12. MRC control; MCR control=`C | 0x30000`.
13. Zero transfers по32 байта в DTCM, начиная с`0x28000000`.
14. MRC control; MCR control=`C | 0xc0000`.
15. Read backing memory и write shadow ITCM по32 байта с одинаковыми числовыми адресами, начиная с0.
16. MRC control; MCR control=`(C & ~0xf0000)|0x50000`.
17. Nested IRQ/FIQ lock.
18. MRC cache-type register.
19. MCR `(c7,c14,2)` в nested way/index order, описанном ниже.
20. Nested IRQ/FIQ restore.
21. MRC control; MCR control=`C & ~0x1005`.
22. Outer IRQ/FIQ restore.

TCM function выполняет9 MRC: семь control reads, один TCM-size read, один cache-type read. Число MCR —`24 + N`, гдеN — количество cache index transfers. Stack accesses и instructions для вычисления значений не являются дополнительными CP15 events.

### Dynamic sizes и edge cases

Длина для обоих TCM вычисляется именно ARM register-shift instructions:

```text
shift = uint32(size_code - 3)
length = uint32(ARM_LSL_register(1, shift) << 12)
```

Для codes3..15 это `4096 << (code−3)`. Для codes0..2 младшие8 бит shift равны253..255; ARM register-shift даёт0. **Но zero/copy loops — do/while**, поэтому при вычисленной длине0 всё равно выполняется первая32-byte transfer. Source сохраняет это поведение; он не подменяет его guarded loop или host-language negative shift.

При обычной ненулевой длине число32-byte transfers=`length/32`; при нуле —1. В ranges для4-битного code signed `bgt` comparisons не переполняются.

TCM init не использует `.secinfo` sizes как размеры физической TCM и не содержит guesses16/32/64KiB. Размеры остаются динамическими.

### Cache event ordering

```text
cache_code = (cache_type >> 18) & 0xf
index_limit = 0x80 << cache_code
for way_base in [0,0x40000000,0x80000000,0xc0000000]:
    for index in [0,32,...,index_limit-32]:
        MCR p15,0,(way_base|index),c7,c14,2
```

Число eventsN=`16 << cache_code`. Это реконструкция конкретной maintenance sequence, не заявление об обнаруженном cache size/associativity. code15 приводит к524288 events; replay должен либо дать достаточный instruction budget, либо явно отмечать такой scenario как непроверенный, а не незаметно обрезать events.

## 4. Точный порядок конечной MPU подготовки

1. IRQ/FIQ lock.
2. MRC control; MCR control=`C & ~0x1005`.
3. MCR regions0..7=`[0x3f,0x37,0x4000003b,0x8000003b,0xc000003b,0x17,0,0]`.
4. MCR extended D/I permissions=`0x00633363`,`0x00633363`.
5. MCR D-cache mask=`0x12`,I-cache mask=`0x12`,buffer mask=`0x12`.
6. MRC control; MCR control=`C | 0x1005`.
7. MCR `(c7,c5,0)=0`, затем `(c7,c6,0)=0`.
8. IRQ/FIQ restore.

Итого2 MRC и17 MCR. Функция сохраняет TCM bits и остальные control bits, меняя только observed masks. Установка protection region sizes не означает наличие физической RAM указанной ёмкости.

## 5. Что должен сравнивать независимый differential replay

Root владеет verifier и будет сравнивать оригинальные инструкции уточнённой модели с этим исходником при fake CP15/shadow TCM. Содержательные проверки:

- полная последовательность `(operation,CRn,CRm,opcode2,value)`;
- начальный/конечный control и region/permission/cache/buffer registers;
- DTCM zero bytes, ITCM backing→shadow bytes и границы transfer;
- сохранение r4-r11, SP, входных IRQ/FIQ mask bits и mode;
-8-byte alignment при каждом BL исходника;
- различные initial control bits, size codes и IRQ/FIQ combinations;
- в том числе codes0..2: первый32-byte transfer должен совпасть с оригиналом, несмотря на нулевой length.

Полный CPSR flags equality нужно трактовать отдельно: extra source instructions не обязаны сохранять caller-clobbered flags. При этом source deliberately сохраняет исходные CMP-based loop endings и restore-only-mask semantics. Общая эквивалентность memory/CP15 effects важнее совпадения caller-saved temporary registers или stack frame layout.

## 6. Неясности, которые faithful source не устраняет

- Sequential output не сверён с аппаратным RAM capture.
- Реальные TCM/cache register values и CPU ID не прочитаны.
- Shadow TCM semantics в replay — архитектурная модель, не наблюдение silicon.
- Поведение reserved size encodings, cache errors, внешнего watchdog и coherency с другими masters неизвестно.
- Этот backend требует IPL-established working RAM/stack; он не инициализирует DDR/NAND/питание и не является самостоятельным BootROM replacement.
- На hardware нет выполненного test, UART trace или recovery proof. Успешная cross-compilation подтверждает только корректность assembly для выбранного instruction target.

Ни build-success, ни modeled differential-success не должны автоматически превращаться в маркировку образа «готов к прошивке».
