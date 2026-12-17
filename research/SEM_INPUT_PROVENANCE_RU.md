# Исходные байты для глубокой проверки semaphore wait/resume

17 октября 2026. Проверка выполнена офлайн из оригинального ZIP и машинных байтов; камера, SD, настройки и MCP-сессии не изменялись.

**Результат: входные байты воспроизводимо получены заново. Это доказывает происхождение исследуемой программной модели, но не её тождество аппаратной распаковке.** Важное уточнение: при исследованном потоке ни один из трёх декодируемых разделов не читает ещё не записанную ячейку словаря. Поэтому конкретное начальное содержимое словаря не влияет на эти три результата, если остальные параметры модели, в частности курсор `0xfee`, верны.

## Воспроизведение без доверия к прежнему отчёту

Из корня проекта, в новый, ещё не существующий каталог:

```sh
python3 open-firmware/tools/sem_input_check.py --output /private/tmp/m1-sem-input-independent
```

Нужны Python 3 и локальный C compiler `cc`; сеть, Ghidra и эмулятор для этой проверки не нужны. Скрипт не извлекает пути ZIP на диск, не меняет исходные файлы и отказывается перезаписывать существующий output directory. Результат этого запуска находится в [provenance.json](../evidence/sem-deep/inputs/provenance.json). Там сохранены команды компиляции/запуска C decoder, версия compiler/Python, хеши всех участвовавших исходников, сырые records, anchors и происхождение каждого выбранного байта. Исходник — [sem_input_check.py](../tools/sem_input_check.py).

Дополнительные anchors задаются явно, например:

```sh
python3 open-firmware/tools/sem_input_check.py --output /private/tmp/m1-sem-extra-inputs --anchor resume_gate:text:0x4e2c:32
```

Формат `name:section:vma:length` использует числа decimal или с `0x`; имя — только аналитическая метка. Оно не доказывает границы функции или принадлежность vendor symbol.

## Цепочка происхождения

1. Локальный ZIP `research/YI-M1-firmware-3.2-int.zip`: 10 274 703 байта, SHA-256 `52e3b0cb6ec5dccb851ab48675ba5bc813c6799631c18a84d8546ef86a422c87`.
2. Единственный member `3.2-int/firmware.bin`: deflate method8, ZIP CRC32 `89236e44`, compressed size8 150 179, uncompressed size11 704 832. ZIP CRC проверен стандартной библиотекой. Member побайтно совпал с отдельным `research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin`, SHA-256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`.
3. Контейнер разобран от начала до конца, без неучтённых хвостов. Все четыре byte-SUM совпали. Body offsets в `firmware.bin`: main `0x100`, ND1 `0x707a00`, IPL `0xb08900`, PTBL `0xb28a00`.
4. Main body `+0x1000..+0x2000`, то есть firmware file `0x1100..0x2100`, содержит secinfo. Проверены next/name pointers, 55 связанных records, ссылка каждого `.ROM.*` на соответствующий runtime record. Сжатый source берётся из `packed.address − .ROM.vector.address`, где raw `.ROM.vector.address=0x10000000`. Эта схема mapping согласована с ранее разобранным loader; сама таблица не является аппаратной трассой.
5. Для каждого потока граница выхода берётся из связанного runtime record. Полные результаты трёх отдельных реализаций — новый scalar decoder с tracing, существующий Python decoder и самостоятельный C decoder — совпали побайтно. Также заново проверено совпадение с текущими `derived/factory-sequential/*`.

Сохранённая локальная HTML-страница производителя показывает ссылку `https://oss.yitechnology.com/images/3.2-int.zip`, Version V3.2-int и Release date `09/05/2018` около строк1100–1108: [локальная копия](../../research/yitechnology-yi-m1-firmware-20191016.html:1100). Её SHA-256 `0494c815ca32a597af0a633405a2c7f924e85d161e75b965ad54b7f4517aa3f1`. Это локальное свидетельство источника загрузки, **не подписанный производителем эталон происхождения ZIP**. Filename страницы не является доказательством времени acquisition. Криптографическая подпись и непрерывная цепочка хранения не установлены; ZIP CRC и SUM не заменяют authentication.

| Раздел | VMA | Сжатый диапазон firmware.bin, начало + длина | Выход | SHA-256 выхода |
|---|---:|---:|---:|---|
| `.text` | `0x2000` | `0x2100 + 3117328` | 4 445 304 | `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65` |
| `.rodata` | `0x43f800` | `0x2fb900 + 4124556` | 5 703 196 | `128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea` |
| `.data` | `0xc09b0000` | `0x6ea900 + 116801` | 339 536 | `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4` |

Каждый поток достиг точной выходной длины без обрезания последней ссылки и оставил ровно один source byte `ff`. Значение этого байта не объявляется терминатором. Сжатые длины берутся из `.ROM.*`, а не из округлённого слота, куда входят дополнительные padding bytes.

## Нельзя линейно пересчитать VMA в compressed file offset

`decoded_offset = VMA − section_VMA` — корректно для выбранного decoded output. Формула `firmware_offset = source_start + decoded_offset` для LZSS неверна. Один reference token даёт несколько bytes и может ссылаться на предыдущие output bytes, которые сами получены из других references.

Поэтому 21 anchor содержит для каждого выбранного байта:

- decoded offset, значение и метку VMA окна;
- file offset флага, bit number и file offset непосредственного token;
- raw token bytes, размер и начало output этого token;
- для reference — ring index и decoded offset предыдущего записанного byte;
- конечный file offset исходного literal либо явное указание чтения начального словаря.

Например первый byte `sem_wait` VMA `0x198eec` имеет decoded offset `0x196eec`, значение `f2`, literal firmware offset1 245 398. Следующий byte `44` произведён reference `53d0` на file offset1 245 399, читающим ранее записанный decoded byte1 666 405; его конечный literal находится на file offset1 245 160. Эти offsets относятся к `firmware.bin`, а не compressed ZIP carrier. ZIP member также сжат, поэтому линейной формулы пересчёта в ZIP file offset нет.

Anchors охватывают sem init/create/delete/signal/wait/release hook, task terminate/initializer, wait success/error/timeout/delete/insertion, timer insertion/after/tick/literals/wrapper, dispatcher и `.data` WSPEC `0xc09cf114`. Это фиксированные окна происхождения байтов, **не доказательство полноты достигнутого CFG**. Для полного replay необходимо добавить окна всех действительно исполненных адресов либо сопоставить trace с целым уже хешированным разделом.

## Что согласовано независимо от семафорных тестов

Проверены заново структурные свойства других данных в тех же результатах:

- startup содержит восемь одинаковых 32-byte STM stores по VMA `0x20cc..0x20ec`;
- в `.rodata` decoded offset966186 и `.data` offset185746 находятся полные последовательности `00..ff`;
- RIFF/WAVE `.rodata` offset`0x19eca8` имеет согласованные chunk bounds и WORD padding; end1 842 390. PCM fields: format1, mono, 48000Hz, 96000bytes/s, block align2, 16bit. Эти размеры/зависимости согласуются между независимыми полями, а не задаются длиной LZSS token.

Это ортогональные проверки правдоподобия декодирования. Они не были эталоном при восстановлении semaphore contract и не зависят от результата sem tests. Однако все они читают одну программно распакованную модель и не являются независимым hardware oracle.

Новый trace также наблюдает чтение байтов, записанных **раньше внутри того же reference token**: `.text`2 099, `.rodata`495 947, `.data`116 339. Это места зависимости от sequential overlap semantics; snapshot-copy decoder не эквивалентен такому алгоритму. Чтений незаписанных первоначальных ячеек — **0/0/0**. Это снимает зависимость конкретного результата от начального zero fill, но не подтверждает весь алгоритм аппаратуры и не даёт обещания для иных firmware streams.

## Что raw IPL доказывает и чего не доказывает

IPL body заново выделен из оригинального контейнера; SHA-256 `3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4` совпал. В `raw_ipl_windows` сохранены bytes, SHA, IPL body offset, firmware file offset и условный runtime VMA для transfer/engine окон.

- Transfer окно IPL `0x79c0..0x7b64` начинается в firmware file `0xb102c0`.
- Engine окно IPL `0x107ac..0x108d0` начинается в firmware file `0xb190ac`.
- Два literal слова IPL `0x10958` и `0x1095c` находятся в firmware file `0xb19258` и `0xb1925c`: `0x301402c0`, `0xfee`.

Ранее сохранённые disassembly/REA analyses можно использовать для интерпретации этих неизменённых байтов: [IPL contract](ipl_decode_contract.md), [annotated disassembly](../evidence/ipl/annotated_disassembly.txt). В новом input check эти analyses не используются как источник compressed/decoded bytes. Наличие instruction, которая записывает `0xfee` в engine register, само по себе не устанавливает все правила LZSS, reset contents, error handling, storage reads/backpressure или реальные RAM bytes после загрузки. Hardware implementation engine здесь не эмулируется.

## Доказательства, которых пока нет

1. Read-only RAM capture штатно загруженных неизменяемых участков `.text/.rodata`, с идентичностью камеры/выпуска, адресами, временем относительно загрузки и повторным чтением. Он должен быть получен через отдельно установленный реальный доступ. Доступность UART/JTAG/trace сейчас не установлена. Для mutable `.data` нужно сравнивать раннее состояние либо только заведомо неизменные поля; полный поздний RAM hash некорректен.
2. Подписанный производителем образ/хеш или независимая acquisition копия с убедительной цепочкой происхождения.
3. Сквозная factory wait→dispatcher→signal/timer/delete/terminate→resume трасса из состояний, полученных штатными create/start/wait. Старые factory IPC тесты вручную подготавливают TCB и входят во внутренний `3f54`; они не доказывают достижимость полного context.
4. Независимая реконструкция контракта сторонним исследователем и аппаратные наблюдения выбранной цепочки. Дополнительный агент и ARM926/ARM946 одного Unicorn не дают внешней независимости.

Точный checklist требований новой цели сохранён отдельно: [requirements.json](../evidence/sem-deep/inputs/requirements.json). Его `pending` означает отсутствие доказательства в **этом input scope**, а не невозможность или отрицательный результат других текущих работ.
