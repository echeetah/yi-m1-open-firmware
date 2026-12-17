# Проверяемая структура контейнера, `.secinfo` и PTBL

Дата: 17 октября 2026. Реализация: `tools/m1fw/container.py`, `tools/m1fw/sections.py`; воспроизведение: `evidence/sections/reproduce.py`; проверки: `tests/test_sections.py`.

Эти модули читают байты, проверяют структуру и арифметические суммы. Они не выполняют код прошивки, не связываются с камерой, не перепаковывают образ и не подтверждают возможность его прошивки. Это независимая реализация по первичным байтам; исходный JavaScript codec не используется.

## Вход и происхождение

Локальный заводской образ:

```
research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin
size:   11704832
SHA256: 360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2
```

Локальный ZIP `research/YI-M1-firmware-3.2-int.zip` содержит тот же поток обновления; тест сравнивает результат чтения с binary побайтово. Бинарники не копируются в `open-firmware/`. В JSON доказательств сохраняются SHA-256 входа и модулей, исходные слова и небольшие записи таблиц с точными смещениями.

```sh
python3 -m unittest discover -s open-firmware/tests -p test_sections.py -v
python3 open-firmware/evidence/sections/reproduce.py
python3 open-firmware/evidence/sections/reproduce.py research/YI-M1-firmware-3.2-int.zip
```

Последние две команды дают одинаковые байтовые результаты разбора; поле source.path отражает выбранный вход. Выход воспроизведения всегда сохраняется в `evidence/sections/factory_manifest.json`.

## API контейнера

```python
from m1fw.container import parse_container, read_container_input, ContainerError

raw = read_container_input(path, zip_member=None, max_bytes=512 * 1024 * 1024)
parts = parse_container(raw)  # list[UpdateSection], SUM проверяется по умолчанию
metadata = [part.to_dict() for part in parts]
body = parts[0].body          # bytes; в JSON не включается
```

`read_container_input()` принимает бинарный файл или ZIP. Для ZIP выбирается единственный файл с basename `firmware.bin`, либо точное имя `zip_member`. Несколько совпадений, отсутствие файла, шифрование, превышение размера и CRC/ZIP errors завершаются ошибкой. Извлечение путей на диск не производится. `max_bytes` ограничивает как обычный вход, так и распакованный размер члена ZIP.

`parse_container(data: bytes, *, verify_sum: bool = True)` проверяет каждый 256-byte ASCII header и ровно `LENGTH` последующих байтов. Обязательные поля: LENGTH, device ID, VER, SUM. DVR и OFFSET могут отсутствовать: в заводской PTBL envelope **нет DVR**. Числа — unsigned decimal uint32. Неизвестные/повторные ключи, недопустимые control bytes, недостающие данные, хвостовые байты, нарушение порядка объявленных section IDs и конфликт device/version/DVR отклоняются. DVR сравнивается между envelope, если оно указано.

`verify_sum=False` предназначен только для осмотра повреждённого входа: структура всё равно проверяется, `sum_valid` остаётся false при несовпадении. CLI и обычная работа должны использовать default true.

SUM вычисляется как сумма всех байтов **тела**, modulo `2^32`. Это не подпись и не доказательство, что иных аппаратных/updater проверок нет.

### Наблюдаемые envelopes

| Index / ID | Header file offset | Body file offset | Declared length | Declared SUM |
|---|---:|---:|---:|---:|
| 0 / unnamed | `0x000000` | `0x000100` | `7370752` | `937595081` |
| 1 / ND1 | `0x707900` | `0x707A00` | `4197888` | `299791776` |
| 2 / IPL | `0xB08800` | `0xB08900` | `131072` | `5714438` |
| 3 / PTBL | `0xB28900` | `0xB28A00` | `4096` | `5181` |

ND1 header дополнительно содержит `OFFSET=23068672` (`0x1600000`). Парсер сохраняет поле как `target_offset`; его физическая интерпретация не подменяется смещением внутри update-файла.

### JSON: UpdateSection.to_dict()

Все offsets/addresses/lengths в JSON — целые **десятичные** числа, не строки. Hex в этом документе нужен для чтения.

| Поле | JSON type | Значение |
|---|---|---|
| index | integer | Порядок envelope, начиная с 0 |
| section_id | string / null | null для первого основного образа |
| header_offset, body_offset, end_offset | integer | Смещения в переданном update stream; end exclusive |
| declared_length | integer | LENGTH тела, без 256-byte header |
| declared_sum, calculated_sum | integer | Header SUM и независимая сумма байтов |
| sum_valid | boolean | Равенство двух сумм |
| device_id, version | string | Текст C59Y1 / VER, без внешней базы моделей |
| dvr | string / null | Необязательное DVR |
| target_offset | integer / null | Необязательное OFFSET, raw semantics |
| following_section_ids | array[string] | Объявленные следующие envelopes |
| raw_header | string | ASCII header без наружного whitespace |
| sha256 | string | SHA-256 тела, lowercase hex, 64 символа |

Не входят в JSON: исполняемый код, body, предположение о безопасности прошивки, пересчитанный whole-image SHA (он находится в общем manifest.source).

## Настоящая связанная `.secinfo`

```python
from m1fw.sections import parse_secinfo, secinfo_metadata, SectionTableError

# Explicit observed v3.2-int profile, not a zero-padding scan:
block = parts[0].body[0x1000:0x2000]
records = parse_secinfo(block, base=0x1000,
                        file_offset=parts[0].body_offset + 0x1000)
meta = secinfo_metadata(block, records, base=0x1000,
                        file_offset=parts[0].body_offset + 0x1000)
```

`base` — логический адрес соответствующего `data[0]`, **не** адрес IPL и **не** whole-file offset. `file_offset` используется только для происхождения. Фабричный `.secinfo` block начинается в main body+0x1000, то есть update file+0x1100. Этот профиль задан явно; парсер не сканирует случайные строки `.text` и не угадывает границы по нулям.

Каждая запись имеет **шесть little-endian uint32**, затем имя:

| Offset записи | Наблюдаемый raw field | Что устанавливается |
|---|---|---|
| `+0x00` | next record pointer | Следующий record address или0 в конце списка |
| `+0x04` | name pointer | Указатель на ASCII имя внутри записи |
| `+0x08` | address | Адрес описываемой секции |
| `+0x0C` | declared length | Точное число описываемых байтов |
| `+0x10` | flags | Raw bits; permission/cache/compression semantics полностью не установлены |
| `+0x14` | related record pointer | Связь ROM/load descriptor с runtime descriptor; назначение load mapping — структурный вывод |

Парсер следует **next/name pointers**. Он не делает `offset += 32`, не ищет следующее имя эвристически и не обрезает тело по17 нулям. Разная длина имён даёт разные размеры записей. Проверяются alignment, границы, NUL termination/ASCII, циклы, повторные имена, memory extent overflow, валидность related pointers, однозначность load links. Текущий поддержанный профиль использует возрастающие адреса записей и single-hop links; обратные/chained links отклоняются явно, а не интерпретируются произвольно.

Найдено **55** записей. Первая `.dtcm`: logical record `0x1000`, next `0x1020`, name `0x1018`. Вторая `.picbase`: logical `0x1020`, next `0x1044`, name `0x1038`. Это уже исключает фиксированный шаг32. Последняя `.ovltext_LIB`: logical record `0x1778`, next0, name `0x1790`.

Самодескриптор `.secinfo` указывает address `0x1000`, length `0x7A4` (1956 байт). Имена/records заканчиваются на local `0x7A0`; последние4 байта declared table — `65 10 75 9a` (LE word `0x9A751065`). Семантика этого trailer **не установлена**: парсер сохраняет его, не объявляет CRC или byte sum. Если declared table length не помещается в переданные байты, это truncation error, включая отсутствие этих4 байт.

### Связи VMA/LMA и точные длины

ROM descriptors через `related_record_address` указывают на runtime descriptors. Для `.ROM.text` поле+0x14 равно `0x10F4`, где начинается `.text`. Поэтому load mapping сохраняется с `load_mapping_status="inferred_from_record_link"`. Это не аппаратно измеренный memory map.

| Runtime section | Runtime logical record | Update file record | VMA | Runtime length | Linked load address | Load length |
|---|---:|---:|---:|---:|---:|---:|
| `.text` | `0x10F4` | `0x11F4` | `0x2000` | `4445304` / `0x43D478` | `0x10002000` | `3117328` / `0x2F9110` |
| `.rodata` | `0x1114` | `0x1214` | `0x43F800` | `5703196` / `0x57061C` | `0x102FB800` | `4124556` / `0x3EEF8C` |
| `.data` | `0x138C` | `0x148C` | `0xC09B0000` | `339536` / `0x52E50` | `0x106EA800` | `116801` / `0x1C841` |

Соответствующие `.ROM.*` records существуют отдельно; их `declared_length` — raw compressed/load lengths, а не runtime lengths. Поля `.text/.rodata/.data` задают точный ожидаемый объём результата. Размеры старых `.decompressed` 4445305/5703198/339542 отличаются на1/2/6 байт и не должны заменять эти длины.

В явной v3.2-int ROM-модели `load_address - 0x10000000` соответствует offset внутри main body. Например0x102FB800 →0x2FB800. Сам `parse_secinfo` не отнимает константу и не читает compressed stream: вызывающий код должен явно выбрать ROM base и проверить полученный диапазон против main body. Из flags1/2 либо имени `.ROM` не выводится аппаратная семантика LZSS-перекрытий.

### JSON: SectionRecord.to_dict()

| Поле | JSON type | Значение |
|---|---|---|
| index, record_offset, record_address, record_size | integer | Порядок, parent-file offset, logical address, число байтов записи |
| name | string | Исходное ASCII имя |
| name_offset, name_address | integer | Parent-file offset / logical address имени |
| next_record_address | integer | Raw next pointer,0=terminal |
| address, declared_length, flags | integer | Raw words+8/+12/+16 |
| related_record_address | integer | Raw word+20;0=нет связи |
| raw_words | array[integer], length6 | Все слова без удаления неизвестных flags |
| virtual_address | integer | Runtime address; для связанного ROM descriptor берётся из target record |
| load_address, load_length, load_record_address | integer / null | Связанный ROM/load address/length/record, либо null |
| load_mapping_status | string | `inferred_from_record_link` либо `not_identified` |

Свойства Python `.length`, `.vma`, `.lma` — aliases для declared_length, virtual_address, load_address. Поле `.address` всегда сохраняет собственный raw address, включая `.ROM.*`; оно никогда не заменяется linked VMA.

`secinfo_metadata()` возвращает base, file_offset, record_count, records_end_offset, declared_table_length, trailer_offset, trailer_hex, trailer_semantics="unknown", supplied_length. Trailer не скрывается как «padding».

## PTBL: именно24-байтовые записи

```python
from m1fw.sections import parse_ptbl

part = next(part for part in parts if part.section_id == "PTBL")
table = parse_ptbl(part.body, file_offset=part.body_offset)
print(table.to_dict())
```

Header12 bytes: `40 50 45 49` (`@PEI`), uint32 version1, uint32 count13. После него ровно13 записей **по24 байта**. Каждая имеет6 little-endian words:

```
partition_id, flags_a, flags_b, ram_address, start_unit, unit_count
```

Названия полей3/4/5 отражают согласованную структуру factory image; значения и происхождение сохраняются полностью, семантика flags остаётся неизвестной. **Размер unit в байтах в PTBL не закодирован**. Известные offsets согласуются с512-byte единицами, но API сохраняет `unit_bytes=null` с пояснением `not_encoded_in_table`. NAND page size и flashability не выводятся.

| Index | PTBL record offset | Partition ID | start_unit | unit_count |
|---:|---:|---:|---:|---:|
| 0 | `0x0C` | `0x10000010` | `0x0200` | `0x0400` |
| 1 | `0x24` | `0x10000021` | `0x0600` | `0x1000` |
| 2 | `0x3C` | `0x10000022` | `0x1600` | `0x5000` |
| 3 | `0x54` | `0x10000101` | `0x6600` | `0x1000` |
| 4 | `0x6C` | `0x10000102` | `0x7600` | `0x1000` |
| 5 | `0x84` | `0x10000103` | `0x8600` | `0x1000` |
| 6 | `0x9C` | `0x10000200` | `0x9600` | `0x5000` |
| 7 | `0xB4` | `0x10000201` | `0xE600` | `0x0800` |
| 8 | `0xCC` | `0x10000202` | `0xEE00` | `0x0800` |
| 9 | `0xE4` | `0x10000203` | `0xF600` | `0x0800` |
| 10 | `0xFC` | `0x10000013` | `0xFE00` | `0x0200` |
| 11 | `0x114` | `0x10000011` | `0x10000` | `0x0200` |
| 12 | `0x12C` | `0x10000012` | `0x10200` | `0x23600` |

### Уточнение `0x2083` и обратный разбор записей 12→1

**[статически] `0x2083` — код команды драйверу при обработке PTBL, а не `partition_id` и не поле записи.** Ни одно из 78 слов тринадцати записей ему не равно: это заново проверено по [4096 исходным байтам PTBL](../evidence/sections/ptbl_record_audit_2026-10-17.json). В исходных инструкциях `0x0010f8b4–0x0010f8bc` вызывающий код передаёт `r0=0x63`, `r1=0x2083`, `r2` как адрес ячейки с указателем на тело PTBL, `r3` как адрес результата; [ветка драйвера](../evidence/directive-p1-replay/ptbl-validator-static/disassembly.txt) `0x00235c44–0x00235c58` сравнивает переданный PTBL с runtime-таблицей по `0xc1574840` через `0x00234b48` и пишет в результат `0` при равенстве, `1` при различии. Это назначение **запроса** `0x2083`. Политика дальнейшего обновления и действительное содержимое runtime-таблицы из этих инструкций не следуют.

**[статически] Поля каждой настоящей PTBL-записи** находятся на offsets `+0x00/+0x04/+0x08/+0x0c/+0x10/+0x14`, все — little-endian `uint32`. Первое слово различает записи (`partition_id`). Второе и третье (`flags_a`, `flags_b`) сохраняются как непрозрачные числа: в заводской таблице их значения коррелируют с группами записей, но функции каждого бита пока нет. Четвёртое (`ram_address`) ненулевое у семи записей и в каждом случае точно совпадает с адресом именованной `.secinfo`-секции. Нуль означает только отсутствие адреса **в этом поле**. Пятое (`start_unit`) и шестое (`unit_count`) задают полуоткрытый диапазон `[start, start+count)` в логических единицах. Все соседние диапазоны таблицы стыкуются без пропусков и перекрытий после записи 0. Размер физической страницы NAND здесь не записан.

**[статически] Проверка flag-паттерна:** среди записей 1→12 `flags_b=2` ровно у семи записей с ненулевым `ram_address`; `flags_a=1` также у записи 2 с нулевым адресом. Поэтому `flags_a=1` нельзя определять просто как «есть RAM-адрес». Совпадение `flags_b=2` с ненулевым адресом в одном образе само по себе не устанавливает смысл flag или поведение загрузчика.

**[статически] Независимый внутренний контроль единицы:** для всех семи записей с ненулевым `ram_address` секция `.secinfo` с тем же адресом имеет длину ровно `unit_count × 512` байт. Поэтому **512 байт на логическую единицу** поддерживаются семью парами исходных структур; это не измерение NAND и не общее правило для других версий прошивки. Например, у записи 1 `0x1000 × 512 = 0x200000` байт, что совпадает с длиной `.user_data`; у записи 11 `0x200 × 512 = 0x40000` байт, что совпадает с `.camadj`. [Статический аудитор](../tools/audit_ptbl_records.py) независимо прочитал PTBL и связанный список `.secinfo` из исходного файла, проверил его SHA-256, 55 записей, семь соответствий, непрерывность диапазонов, `SUM=5181` и нулевой хвост. Код прошивки при этом не исполнялся.

Ниже записи идут **в обратном порядке, от последней к записи 1**. Колонка `.secinfo` означает только точное совпадение `ram_address` и условной длины при 512 байтах на unit с именованной записью; она **не** подтверждает фактическое содержимое раздела NAND. File offset — начало записи относительно всего `firmware.bin`; исходные 24 байта каждой строки есть в [машиночитаемом протоколе](../evidence/sections/ptbl_record_audit_2026-10-17.json). Запись 0 оставлена в прежнем описании выше.

| № | File offset | `partition_id` | `flags_a/b` | `ram_address` | `start_unit` | `unit_count` | End excl. | Совпадение `.secinfo` |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 12 | `0xB28B2C` | `0x10000012` | `0/1` | `0` | `0x10200` | `0x23600` | `0x33800` | нет |
| 11 | `0xB28B14` | `0x10000011` | `1/2` | `0xDFFA0000` | `0x10000` | `0x0200` | `0x10200` | `.camadj`, `0x40000` байт |
| 10 | `0xB28AFC` | `0x10000013` | `1/2` | `0xDFFE0000` | `0x0FE00` | `0x0200` | `0x10000` | `.camdef`, `0x40000` байт |
| 9 | `0xB28AE4` | `0x10000203` | `1/2` | `0xC2C00000` | `0x0F600` | `0x0800` | `0x0FE00` | `.data3`, `0x100000` байт |
| 8 | `0xB28ACC` | `0x10000202` | `1/2` | `0xC2B00000` | `0x0EE00` | `0x0800` | `0x0F600` | `.data2`, `0x100000` байт |
| 7 | `0xB28AB4` | `0x10000201` | `1/2` | `0xC2A00000` | `0x0E600` | `0x0800` | `0x0EE00` | `.data1`, `0x100000` байт |
| 6 | `0xB28A9C` | `0x10000200` | `1/2` | `0xC2000000` | `0x09600` | `0x5000` | `0x0E600` | `.data0`, `0xA00000` байт |
| 5 | `0xB28A84` | `0x10000103` | `0/0` | `0` | `0x08600` | `0x1000` | `0x09600` | нет |
| 4 | `0xB28A6C` | `0x10000102` | `0/0` | `0` | `0x07600` | `0x1000` | `0x08600` | нет |
| 3 | `0xB28A54` | `0x10000101` | `0/0` | `0` | `0x06600` | `0x1000` | `0x07600` | нет |
| 2 | `0xB28A3C` | `0x10000022` | `1/0` | `0` | `0x01600` | `0x5000` | `0x06600` | нет |
| 1 | `0xB28A24` | `0x10000021` | `1/2` | `0xC1E00000` | `0x00600` | `0x1000` | `0x01600` | `.user_data`, `0x200000` байт |

**[статически] Что именно установлено по оставшимся записям:** у 12 есть самый длинный непрерывный диапазон таблицы и нет RAM-адреса; тип файловой системы из этих шести слов не виден. Записи 11 и 10 структурно соответствуют именам `.camadj` и `.camdef` в `.secinfo`, но конкретные калибровки и карты дефектов здесь не исследованы. Записи 9→6 соответствуют `.data3`→`.data0` по адресу и длине; названия говорят о секциях RAM, а не о языках, цветовых LUT или OSD-содержимом. Записи 5→3 образуют группу ID `0x10000103`→`0x10000101` с одинаковыми flags и длинами, но не содержат адреса, связывающего каждую с `.xc_subcpu`, `.lens_cpu` или `.subcpu_OEM`. У записи 2 отдельная комбинация flags `1/0`; назвать её «ядром ОС» по одной PTBL нельзя. Запись 1 структурно совпадает с `.user_data`, но тип и состав сохранённых настроек требуют чтения содержимого/кода его потребителя.

**[ГИПОТЕЗА]** Названия «внутренний FAT32», «main kernel», конкретные сопроцессоры, языковые пакеты, калибровки и карты дефектов, встречающиеся в ранних картах проекта, могут оказаться верными. Настоящая таблица и семь совпадений `.secinfo` не доказывают эти назначения. Для подтверждения нужен независимый разбор данных соответствующего раздела или вызовов, которые читают его `partition_id`; один шаблон чисел для этого недостаточен.

Таблица заканчивается local offset0x144, оставшаяся часть4096-byte body нулевая. Проверяются magic/version/count, чтение всех records, duplicate/zero IDs, unit extent overflow, zero padding. Парсер не пытается назвать partition по совпадению substring из `.secinfo`.

### JSON: PartitionTable.to_dict()

Table fields: magic string `@PEI`; file_offset/version/declared_count/record_size/padding_length integer; unit_bytes null; unit_bytes_status string `not_encoded_in_table`; records array.

Каждая запись: index, record_offset, partition_id, flags_a, flags_b, ram_address, start_unit, unit_count — integer; raw_words — массив6 integers; field_semantics_status — строка `layout_observed_semantics_partly_inferred`.

Python `.records` и `.entries` возвращают одну tuple[PartitionRecord,...]. JSON использует только ключ `records`, чтобы не дублировать таблицу.

## Errata 17 октября: ошибка предыдущего аудита

При реализации независимого парсера обнаружена **ошибка этого аудитора**, а не исходного исследования: старый `agent-tasks/audit-2026-10-16/claims_reproduce.py` группировал PTBL по7 uint32/28 байтам. Это захватывало следующий partition ID как последнее слово предыдущей записи. Старые `claims_data.json` и §11 `RESEARCH_CLAIMS_AUDIT.md` вследствие этого указывали ложные record offsets0x7C/0x98.

Правильные первичные байты:

```
PTBL+0x6c: 02 01 00 10 00 00 00 00 00 00 00 00
           00 00 00 00 00 76 00 00 00 10 00 00
           ID10000102, start7600, count1000

PTBL+0x84: 03 01 00 10 00 00 00 00 00 00 00 00
           00 00 00 00 00 86 00 00 00 10 00 00
           ID10000103, start8600, count1000
```

Следовательно, сами пары ID/start в прежнем выводе были правильными, но offsets и группировка JSON — нет. Новая реализация проверяет header count13, весь диапазон записей и zero padding; malformed tests специально проверяют24-byte шаг. Машиночитаемая поправка: `evidence/sections/errata_2026-10-17.json`. Исходный ошибочный результат должен сохраняться в истории/архиве при пересчёте прежних manifest; исправление нельзя представлять как будто ошибка никогда не существовала.

Второе уточнение: многие старые документы говорили о54 `.secinfo` records. Связанный список содержит **55**, включая последнюю `.ovltext_LIB` с next0. Парсер следует указателям до terminal record, а не заранее выбранному числу.

## Границы уверенности

Подтверждены структура envelopes иSUM,55 связанных records с raw flags/lengths,13 partition records с точными offsets. Load/runtime связи явно маркированы структурными выводами. Не установлены смыслы всех flag bits, trailer checksum, физический объём RAM/NAND, назначение каждого hardware processor, цифровые подписи/updater policy, аппаратная модель декодирования или безопасность модифицированного образа. Строгий структурный parser — необходимая основа воспроизводимого анализа, но не замена этим исследованиям.

### Ресурсы и критика уточнения PTBL

**[статически, host-проверка]** Перед новым чтением проверены системные `vm_stat`, `memory_pressure` и тепловая телеметрия: индикатор `free+inactive+speculative` составил 4476,1 MiB, reported free percentage — 55%, throttled pages — 0. [Ограниченный запуск статического аудитора](../evidence/sections/ptbl-record-audit-run.json) завершился за 0,016 с wall, 0,012 с CPU, peak RSS 33,7 MiB при порогах 30 с/4 с/128 MiB. `nice=19` sandbox не разрешил; это не представлено как применённое ограничение. Исполнялся только host-скрипт, который читает локальные байты; ни код прошивки, ни эмулятор, ни устройство не запускались.

1. **[статически]** 512-байтная логическая единица подтверждается внутренним совпадением **двух таблиц одного заводского файла**, а не измерением NAND или документацией контроллера. Физическая страница, spare/OOB и резервные блоки остаются неизвестными.
2. **[статически]** Семь совпадений `ram_address`/длины дают надёжную структурную привязку к именам `.secinfo`, но не содержат байтов самих разделов. Назначения вроде FAT32, языка, калибровки, видеокода или токенов из них не выводятся.
3. **[статически]** `flags_a/b` и смысл `partition_id` как маршрута записи не проверены трассой всех потребителей. Даже найденная команда `0x2083` сравнивает PTBL с неизвестной runtime-таблицей и сама по себе не доказывает, что модифицированный контейнер будет принят.
4. **[ГИПОТЕЗА]** В другой версии обновления число записей, их порядок и масштаб logical unit могут отличаться. Этот разбор относится только к `firmware.bin` 3.2-int с указанным SHA-256.
