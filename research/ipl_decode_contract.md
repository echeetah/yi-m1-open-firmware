# Контракт первичного IPL и аппаратной распаковки: v3.2-int

Дата: 2026-10-17. Статус: независимо воспроизведённые статические наблюдения исходного IPL; аппаратная семантика LZSS ещё не установлена. Камера и прошивка не запускались и не изменялись.

Это исследование уточняет загрузочные адреса, настоящие длины и выбор пути direct-copy/hardware-unpack. Оно не объявляет существующий модифицированный образ пригодным к прошивке и не реализует recovery или запись NAND.

## Воспроизведение и идентичность

```sh
python3 open-firmware/tools/trace_ipl.py
```

Скрипт требует установленный `capstone`, проверяет SHA-256 входов и отказывается применять фиксированные offsets к другой прошивке. Можно передать `--ipl`, `--section0`, `--output`; исходные файлы только читаются. Все значения таблицы получены из linked `.secinfo`, без импорта старого LZSS codec.

| Вход | Размер | SHA-256 |
|---|---:|---|
| `agent-tasks/work/unpack_original/firmware.bin.2.IPL` | 131 072 | `3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4` |
| `agent-tasks/work/unpack_original/firmware.bin.0` | 7 370 752 | `2648b84f575cfc8a9669d35182e5f0e822f64d017d1ff0e22533adf1d74b2692` |

Выходы:

- `open-firmware/evidence/ipl/contract.json`: 55 linked records, input provenance, boot mapping, transfer arithmetic, разрешённые PC-relative literals;
- `open-firmware/evidence/ipl/annotated_disassembly.txt`: машинные байты, raw offsets, реальные runtime VMA и значения literals;
- `open-firmware/evidence/ipl/decoder_search.json`: границы поиска software decoder и найденные числовые кандидаты, которые не выдаются за настоящие функции.

Второй, независимый инструментальный путь — REA/Ghidra 12.1.2, выполненный основным исследователем. Он подтверждает getters, loader и engine по производному IPL payload, SHA `3db167df1311dbd3b325a516588499100fe8ed111ad3d6162aae904648d8d3fb`. Производный файл — исходный IPL от raw offset `0x4000` до конца файла; его полный размер не следует путать с размером, который читает boot stub. Provenance: `open-firmware/evidence/rea/ipl-main-payload.provenance.json`.

- loader: `ipl-section-loader.json`, Evidence `ev_84ed81742e273cf04ea5b05ebfcf2e761f2cee2da769f7a087c962473422aa3f`;
- engine: `ipl-decode-engine.json`, Evidence `ev_e7c11d956f465324071cf98b668649f6d0cd349a4ecfc9e95b73c2f237ba8010`;
- alias helper: `helper-0x2300399c.json`, Evidence `ev_d975b199870a926894360ea81ed02fc52afbb6abf833c830e6955e1878818e89`.

REA pseudocode — декомпиляторная модель, не исходный код. Граница между raw offset и runtime VMA ниже подтверждается непосредственно инструкциями bootstrap.

## 1. Исправленная карта самого IPL

Важное уточнение к прежним исследованиям: для основной части IPL **runtime VMA не равен файловому offset**.

### 1.1 Четыре одинаковых bootstrap блока

Диапазоны raw `[0x0000,0x1000)`, `[0x1000,0x2000)`, `[0x2000,0x3000)`, `[0x3000,0x4000)` побайтно одинаковы. Начальная таблица ARM vectors ссылается на reset entry `0xfc` (literal raw `0x20`). Это свидетельство четырёх копий stub, но не доказательство конкретного алгоритма ROM fallback между ними: BootROM в предоставленном файле отсутствует.

В первом stub:

```arm
; raw 0x40..0x80, исполнение stub моделируется от VMA0
0x44: ldr r0, [pc, #0x28]  ; raw0x74 = 0x0000dbff
0x48: ldr r2, [pc, #0x28]  ; raw0x78 = 0x23000000
0x4c: lsr r1, r0, #11      ; r1 = 27
0x50: mov r0, #8           ; r0 = 8
0x54: blx 0x526            ; Thumb read routine
...
0x7c: ldr pc, [pc, #-4]    ; raw0x80 = 0x23000408
```

Thumb процедура `0x526` вызывает `0x3ea`, предварительно умножив начальный индекс и count на четыре (`lsls ...,#2`, raw `0x6c8`, `0x6ca`). В контексте исходного NAND image это согласуется с 2048-байтными страницами поверх 512-байтных подблоков. При такой единице исходное начало — page8 = raw `0x4000`, прочитано 27 страниц = `0xd800` = 55 296 байт.

**Непосредственно наблюдаемое:** r0=8, r1=27, r2=`0x23000000`, последующий прыжок=`0x23000408`, преобразование единиц x4. **Вывод с сильной поддержкой:** main payload raw `[0x4000,0x11800)` загружается в RAM `[0x23000000,0x2300d800)`. Это также согласуется с многочисленными абсолютными указателями в самом main payload.

### 1.2 Формула и адреса функций

```text
main_IPL_runtime_VMA = 0x23000000 + raw_IPL_offset - 0x4000
raw_IPL_offset      = 0x4000 + runtime_VMA - 0x23000000
```

| Назначение | Raw offset в IPL | Runtime VMA |
|---|---:|---:|
| Главная entry | `0x4408` | `0x23000408` |
| Getter address (+8) | `0x4c70` | `0x23000c70` |
| Getter length (+0xc) | `0x4c80` | `0x23000c80` |
| Getter flags (+0x10) | `0x4c90` | `0x23000c90` |
| Getter target record (+0x14) | `0x4ca0` | `0x23000ca0` |
| Pointer conversion/default state | `0x4bc8`, `0x4bd8` | `0x23000bc8`, `0x23000bd8` |
| Target address normalization | `0x799c` | `0x2300399c` |
| Transfer одного section record | `0x79c0` | `0x230039c0` |
| Walk секций | `0x7c48` | `0x23003c48` |
| Engine init | `0x10714` | `0x2300c714` |
| Engine program/start | `0x107ac` | `0x2300c7ac` |
| Engine wait/reset | `0x108d0` | `0x2300c8d0` |

Старые записи вида «IPL функция `0x107ac`» корректно трактовать как **raw offset**, а не адрес функции после bootstrap. Нельзя смешивать их с адресами `.text` main camera application, где VMA вычисляется другим образом.

## 2. Формат linked `.secinfo` установлен по getter code

Начальный record в секции0 лежит по `0x1000`. Это последовательность linked records, а не таблица фиксированного stride: названия разной длины располагаются между ними. Для каждого record первые 24 байта:

```c
/* Наша реконструкция по реальным loads, не vendor header. */
struct section_record {
    uint32_t next_pointer;           /* +0x00 */
    uint32_t name_pointer;           /* +0x04 */
    uint32_t address;                /* +0x08 */
    uint32_t length;                 /* +0x0c */
    uint32_t flags;                  /* +0x10 */
    uint32_t target_record_pointer;  /* +0x14 */
};
```

`0x23000c70/80/90` возвращают поля +8/+c/+10 непосредственно. `0x23000ca0` загружает поле +14 и вызывает текущий pointer normalizer через глобальный указатель `0x2300d1a0`. Это не ещё одна длина и не destination address напрямую.

Raw `0x111a0`, runtime `0x2300d1a0`, исходно содержит `0x23000bc8`, identity helper. Функция runtime `0x23000c14` может заменить его на `0x23000bd8`; последний переводит low-nibble-relative pointers добавлением `0x40000000`, пропускает pointers в соответствующем high-nibble регионе и отвергает другие. Следовательно, нельзя глобально интерпретировать все 32-битные pointers одинаково: режим normalizer является состоянием IPL.

Getter `.name` и `.next` также используют этот normalizer. В host parser low pointers из factory `.secinfo` разрешаются относительно начала секции0. Это документированное правило локального формата, а не утверждение о текущем runtime mode IPL.

Точная связь для compressed секций:

| ROM record (offset section0) | ROM name | Source address | Source length | Target record | Target address | Target length |
|---|---|---:|---:|---:|---:|---:|
| `0x121c` | `.ROM.text` | `0x10002000` | 3 117 328 | `0x10f4` `.text` | `0x00002000` | **4 445 304** |
| `0x1240` | `.ROM.rodata` | `0x102fb800` | 4 124 556 | `0x1114` `.rodata` | `0x0043f800` | **5 703 196** |
| `0x1264` | `.ROM.data` | `0x106ea800` | 116 801 | `0x138c` `.data` | `0xc09b0000` | **339 536** |

Для чтения файла source addresses преобразуются в offsets вычитанием `.ROM.vector.address = 0x10000000`: получаются `0x2000`, `0x2fb800`, `0x6ea800`. Они совпадают с началами сжатых слотов factory section0. В едином update container к этим offsets добавляется 256 байт header0; таблицы themselves относятся к телу секции0.

**Практический результат:** точные выходные длины известны из исходного несжатого блока. Значения 4 445 305 / 5 703 198 / 339 542 сохранённых старых `.decompressed` являются длинами эвристического host decoder, а не контрактом loader.

## 3. Алгоритм выбора direct read / hardware engine

Procedure runtime `0x230039c0` принимает:

- r0: ROM section record;
- r1: reference ROM base record — в исследуемом walk это `.ROM.vector`;
- r2: partition descriptor, поле +0x10 используется как base в 512-байтных единицах;
- r3: storage interface object, косвенный read callback по +0x20.

Названия параметров — реконструкция по dataflow. Точный тип storage interface и NAND partition numbering в этой работе не восстановлены.

Арифметика прямо из ARM:

```text
source_len  = get_length(ROM_record)
source_count = uint32(source_len - 0xfffffe01) >> 9
             = ceil(source_len / 512) для этих небольших длин
source_sector = uint32(partition[+0x10] * 512
                       + ROM_record.address - ROM_base.address
                       - 0xfffffe01) >> 9
target_record = get_target_record(ROM_record)
```

Если source_count=0, процедура возвращает0 без read и engine. Иначе:

```text
если (ROM_record.flags & 0x30) != 0
    либо source_len == target_record.length:
        read(source_sector, source_count, normalize(target_record.address))
иначе:
        hardware path
```

Не требуется предполагать «бит1 означает compression»: выбор реально зависит от **flags mask и сравнения двух длин**. `.ROM.vector`, `.ROM.itcm`, `.ROM.secinfo`, `.ROM.syscall` идут direct path. `.ROM.text/.rodata/.data` имеют несовпадающие длины и не проходят flags mask; идут hardware path.

Target normalization в runtime `0x2300399c`:

```text
если (target_address & 0xf0000000) == 0:
    target_address += 0x40000000
иначе:
    address сохраняется
```

Таким образом, engine получает `.text` output `0x40002000`, `.rodata` output `0x4043f800`, `.data` output `0xc09b0000`. Это **наблюдаемое преобразование адресов**. Назвать регионы cached/uncached alias или утверждать физический адрес по нему одному нельзя: такая интерпретация требует карты SoC.

## 4. Hardware path: output длина, входной scratch и необычный overread

При source_len >2048:

1. Read первые **4 x512 байта** в scratch `0x43000000`.
2. r0 engine mode=`8`; r1 input=`0x43000000`; r2 output=`normalize(target.address)`; r3=`target.length`.
3. Вызов engine runtime `0x2300c7ac`.
4. Дополнительный read из source_sector+4 в scratch+`0x800`.
5. Вызов wait runtime `0x2300c8d0`.

При source_len <=2048 count первого read=ceil(source_len/512), mode=`0x28`, дополнительного read нет.

### 4.1 Установлено: r3 — выходная, а не сжатая длина

Перед engine call raw `0x7ae0–0x7b08` получает target.length getter-ом `0x4c80` и сохраняет в r8, затем `mov r3,r8`. Именно это значение записывается в MMIO length-register pair.

| Секция | Длина input по ROM record | Длина r3, передаваемая engine |
|---|---:|---:|
| `.text` | 3 117 328 | **4 445 304** |
| `.rodata` | 4 124 556 | **5 703 196** |
| `.data` | 116 801 | **339 536** |

**Сильный вывод:** loader задаёт известную конечную длину результата, а не ищет 17 нулей как host tool. **Ограничение:** точное поведение hardware при неверном потоке/достижении этого лимита ещё не измерено. Нельзя автоматически считать лишние input нули безопасными на любых настройках engine.

### 4.2 Второй count нельзя упрощать до точного remainder

Raw literal `0x8260`, runtime `0x23004260`, содержит **`0x381` (897)**. Второй read count вычисляется как:

```text
uint32(source_len - 0x381) >> 9
```

Это не `ceil(source_len/512)-4`. Такое упрощение потеряло бы наблюдаемую особенность исходной прошивки.

| Секция | ceil(input/512) | Первый count | Второй count | Всего прочитано | Размер source slot |
|---|---:|---:|---:|---:|---:|
| `.text` | 6 089 | 4 | 6 086 | **3 118 080** | 3 119 104 |
| `.rodata` | 8 056 | 4 | 8 054 | **4 125 696** | 4 124 672 |
| `.data` | 229 | 4 | 226 | **117 760** | 118 784 |

Для `.rodata` арифметика read callback включает 1024 байта следующего source slot. Это наблюдение о запрашиваемых count, не доказательство повреждения: hardware может остановиться по выходной длине раньше, а storage interface может иметь дополнительную семантику. Намеренное/случайное происхождение `0x381`, адрес scratch bounds и обработка ошибок read пока не установлены.

После engine start дополнительное чтение выполняется **до** wait. Это похоже на overlap аппаратной обработки и заполнения оставшегося input, но механизмы backpressure/арбитража/ожидания в engine неизвестны.

## 5. MMIO контракт engine: факты и неизвестные

Procedure runtime `0x2300c7ac`, raw `0x107ac`, использует register block `0x301402c0` (literal raw `0x10958`).

| MMIO offset от `0x301402c0` | Записываемое значение | Основание raw IPL |
|---|---|---|
| `+0x0c` (16 bit) | low16((input−`0x40000000`)>>3) | `0x107d4–0x107dc` |
| `+0x08` (16 bit) | low16((input−`0x40000000`)>>19) | `0x107e0–0x107ec` |
| `+0x14` (16 bit) | low16((output−`0x40000000`)>>3) | `0x107f0–0x107fc` |
| `+0x10` (16 bit) | low16((output−`0x40000000`)>>19) | `0x10800–0x1080c` |
| `+0x28` (16 bit) | low16(output_length) | `0x10810–0x10818` |
| `+0x24` (16 bit) | high16(output_length) | `0x1081c–0x10824` |
| `+0x00` | сначала32-bit0, затем16-bit1 | `0x10828–0x10830` |
| `+0x5c` (16 bit) | **`0x0fee`** | `0x10834–0x1083c`; literal raw `0x1095c` |
| `+0x60` (16 bit) | 0 | `0x10840–0x10844` |
| `+0x64` (16 bit) | 4 повторно, затем3 после настройки | `0x10848–0x108b0` |
| `+0x58` (16 bit) | `0x5000` | `0x10894–0x1089c` |
| `+0x00` (32 bit) | current OR mode OR2 | `0x108b4–0x108c0` |

Слово `0xfee` согласуется с начальным ring index традиционной LZSS модели; это **сопоставление**, а не документированное имя register. Ни initial dictionary bytes, ни semantics self-overlap не видны из этих stores.

Wait runtime `0x2300c8d0` читает другой register block `0x30140280`, ждёт установки bit `0x4000` (`raw0x108d8–0x108e0`), затем устанавливает этот bit записью и перестраивает несколько register полей. В прослеженном коротком wait нет явного timeout. Это не означает отсутствие watchdog в других задачах/аппаратуре.

## 6. Software decoder: граница отрицательного результата

Прослежены первичный NAND stub, section getters, section lookup/walk, direct-read/hardware branch, engine setup/start/wait, указатели literals. В несжатом section0 prefix `[0,0x2000)` находятся vector/itcm/section records; альтернативный software LZSS decoder в этих прослеженных путях не найден.

Дополнительно скрипт фиксирует aligned32-bit constants `0xfee`, `0xfff`, `0x1000`, `0xf` в первой копии bootstrap, загружаемом main IPL и несжатом section0 prefix. ARM/Thumb numerical instruction candidates сохранены отдельно и **не считаются функциями**: в двоичных данных случайно декодируются похожие инструкции.

Корректный отрицательный вывод: **в анализируемой загрузочной цепи распаковка отдана аппаратному engine; доступный software oracle из этой цепи не извлечён**. Не доказано отсутствие software decoder во всём IPL, BootROM или других прошивках; не изучены все непрямые storage callbacks, все Thumb routines и все аппаратные режимы.

## 7. Следующий надёжный oracle

На этом этапе можно и нужно независимо проверять host codec по связям source/target lengths из `.secinfo`, повторяемости таблиц и инструкций. Это уже устраняет произвольные длины и многие ложные адреса. Для выбора аппаратной semantics нужны доказательства другого класса:

1. **Read-only RAM capture штатной камеры после factory boot.** Получить точные диапазоны `.text [0x2000,0x43f478)`, `.rodata [0x43f800,0x9afe1c)` и `.data [0xc09b0000,0xc0a02e50)` через заранее подтверждённый способ чтения памяти. Нельзя считать наличие строк `UploadML`/debug commands достаточным доказательством готового read primitive. `.data` может измениться при boot, поэтому первым oracle лучше `.text`/неизменяемые `.rodata` regions. Потребуются provenance аппаратного образца, временная точка capture и отмеченные runtime modifications.
2. **Достоверная документация регистра engine или эталонная vendor software implementation для этого же режима.** Совпадение window/index со стандартным LZSS само по себе не подтверждает initial dictionary/overlap. Образец с перекрывающейся ссылкой и непериодическим хвостом различает snapshot и sequential; начальные ссылки различают startup dictionary models.
3. **Второй независимо проверенный artifact** с соответствующей разжатой частью и хешем. Например, тот же embedded Broadcom firmware из vendor distribution может дать ограниченный oracle для конкретного `.rodata` диапазона, если совпадение доказано по заголовку/версии/длине/CRC или полному hash. Его нельзя переносить автоматически на весь image.

Ни один из этих шагов не требует объявлять старую patched firmware готовой к flashing. Root реализует host tooling отдельно. Этот контракт даёт инструментарий для правильного выбора длины, mappings и evidence provenance, но не заменяет независимую аппаратную проверку.

## Реестр выводов

| Вопрос | Статус | Основание |
|---|---|---|
| Main IPL VMA mapping | Установлен статикой с сильным cross-check | bootstrap args/jump и absolute pointers |
| Record fields и ROM→target links | Установлены | raw getters,55 parsed records,REA helpers |
| Exact `.text/.rodata/.data` lengths | Установлены для factory v3.2-int | исходный несжатый `.secinfo` |
| Engine r3 meaning | Установлен как target length | caller dataflow + MMIO writes |
| Source callback counts и unusual0x381 | Установлена арифметика | literals и ARM instructions; назначение неизвестно |
| Self-overlap semantics/initial dictionary | Открыто | hardware internals не доступны |
| Альтернативный software decoder | Не найден в ограниченной прослеженной цепи | bounded evidence; отсутствие глобально не доказано |
| BootROM recovery/signature acceptance | За пределами доказанного | BootROM dump и аппаратные наблюдения отсутствуют |
