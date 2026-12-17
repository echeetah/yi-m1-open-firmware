# REA HTTP traversal, проход 2: независимая перепроверка и финальный вердикт

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-28`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1 как второй декодер** — 12 окон по VMA, структурное сравнение мнемоник и числовых операндов; повторное чтение литералов callback'ов/очереди.
Камера/прибор не использовались, HTTP **не отправлялся**, код не исполнялся.
Evidence: [`evidence/rea-http-traversal-second-pass.json`](../evidence/rea-http-traversal-second-pass.json), генератор [`evidence/rea-http-traversal-second-pass.py`](../evidence/rea-http-traversal-second-pass.py) — **15 проверок, 0 расхождений, 12 окон**.
Проход 1: [REA_HTTP_TRAVERSAL_FIRST_PASS_RU.md](REA_HTTP_TRAVERSAL_FIRST_PASS_RU.md), [`evidence/rea-http-traversal-first-pass.json`](../evidence/rea-http-traversal-first-pass.json).

---

## 1. Итог перепроверки (15/15, 0 расхождений)

| Что проверялось | Окно | Результат |
|---|---|---|
| GetFile case → очередь | `0x15488c add r0,r4,#4; 0x154890 bl 0x24d08` | OK |
| GetFileList case → очередь | `0x1547e0 ldr r0,[r0,#4]; 0x1547e4 b 0x24d30` | OK |
| GetFileInfo case → очередь | `0x1547f8 mov r0,sp; 0x1547fc bl 0x24da0` | OK |
| Обёртка `0x24d08`: литерал callback'а | `push {lr}; movs r1,r0; popeq {pc}; ldr r0,[pc]` | OK |
| Обёртка `0x24c6c` (12 Б) → `0x24bfc` → `0x26c94` | `mov r2,#12; b 0x24bfc` | OK |
| Примитив `0x26c94`: `{type=0x15, payload, callback@+0x208}` | `str r3,[sp]`; `str r0,[sp,#0x208]`; `memcpy`; `mov r2,#0x20c`; `bl 0x126d88` | OK |
| `0x126d88` = queue send | `push`; `movs`; `ldrgt [r4,#8]`; `mov r0,#3`; `pop` | OK |
| `0x22dac` path_prepare | memset 32 (`mov r1,#0x20`/`0x18e000`); `cmp '/'` / `cmpne '\'`; `movne 'M'`/`moveq 'L'`; `strb ':'`; memcpy; per-char `0x3eae24`; `str r5,[r6]` | OK |
| `0x3eae24` — `'/'→'\\'` | `cmp r1,#0x2f`; `moveq r1,#0x5c`; `strbeq` | OK |
| `0x2a200` — селектор тома | `mov r2,#0x1c`; `ldr r1,[pc]`; `ldrb r0,[r1,r2]`; `bx lr` | OK |
| UploadML `sprintf("/XIAOYI/MASTER/%s", name)` → `0xc1514a60` → очередь `0x24c6c` | `0x152e80–0x152eb4` | OK |
| Гаджет `0x3fbe1c` = sprintf(dst=r4, fmt=r1, arg=r2) | `mov r5,lr; mov r0,r4; bl 0x190b9c` | OK |
| Литералы: callbacks, ML-буфер, объект очереди | `0x24268`, `0x24ac4`, `0x24958`, `0x23fc8`, `0xc1514a60`, `0xc14e1258` | OK |

## 2. Финальная цепочка (сводка)

```
HTTP: GetFile/GetFileInfo/GetFileList/UploadML
 → low-type case (0x154860/0x1547e8/0x1547e0/0x154b48)
 → wrapper 0x24d08 / 0x24da0 / 0x24d30 / 0x24c6c   (литерал callback'а + размер payload)
 → 0x26c94: msg {u32 type=0x15; payload; u32 callback@0x208}, 0x20c байт
 → 0x126d88: queue_send(queue=[0xc14e1258], msg, 0x20c)
 → callback: GetFile 0x24268, GetFileInfo 0x24ac4, GetFileList 0x24958, UploadML/ML 0x23fc8
 → callback 0x22dac path_prepare:
      absolute («/…» или «\…») → "M:"/"L:" (том из 0x2a200) + memcpy;
      относительный («..\…», «foo») → memcpy дословно;
      затем 0x3eae24: '/' → '\';
      подготовленный буфер (32 Б) возвращается в сообщение;
 → дальше вызовы 0x20db4/0x14f368/0x160dc/0x163300/0xe733c/0xe1930/0x10a3d4/0x2f4ff8/0x31560c/0xf06c4/0x85ea4
   (функция открытия/резолва ФС НЕ локализована)
```
UploadML дополнительно: `name` → `sprintf("/XIAOYI/MASTER/%s", name)` в глобальный буфер `0xc1514a60` → очередь → callback `0x23fc8`.

## 3. (a)–(d): финальный вердикт

### (a) Где реально вызывается open()/FS-операция

`[Статически]` Цепочка **handler → очередь → файловая задача (callback) → подготовка пути** прослежена до конца: callback-адреса получены из литералов обёрток и перепроверены вторым декодером. Дальше callback вызывает ряд функций, но **функция open by path / резолвер ФС не идентифицирована**; список кандидатов приведён в проходе 1 §1.4. Это единственная оставшаяся неопределённость в трассе.

### (b) Нормализация и корни

`[Статически]` Все проверки нормализации, которые есть в приложении, — это:
* выбор тома/диска (`0x2a200` → `"M:"`/`"L:"`) для путей с ведущим `/`/`\`;
* замена `'/'` → `'\'` (`0x3eae24`);
* разбор расширения (`0x22cc0`/`0x43ce0`) — не имеет отношения к `..`.
**Нормализации `.`/`..` нет; относительные пути не отвергаются; whitelist каталогов в этом слое отсутствует.**
`[Статически]` Известные каталоги/строки: `/DCIM` (`0x527df8`), `/XIAOYI/MASTER` (`0x6b8088`), `MISC` (`0x52f685`). Тома — `M:` и `L:`.
`[ГИПОТЕЗА]` Если ФС резолвит `..` (FAT-подобные тома содержат записи `.`/`..`), из этих каталогов можно выйти в корень тома.

### (c) Конкретный вывод: достижим ли traversal

**Ответ: на уровне приложения — НЕ блокируется; итоговая достижимость УСЛОВНАЯ — зависит только от ФС-драйвера.**
* `[Статически]` Приложение передаёт в ФС путь с `..` как есть; для UploadML — вообще подставляет имя в путь через sprintf без фильтрации. Если бы ФС-слой был строгим, блокировка была бы видна здесь или в `0x22dac` — её нет.
* `[ГИПОТЕЗА]` Traversal работает, если open/резолвер ФС трактует `..` как обычный элемент каталога (типично для FAT/Windows-путей, а путь здесь именно Windows-style с `\`). Если драйвер отвергает `..` или нормализует внутри корня тома — traversal не работает, и блокировка находится **именно в драйвере/FS-API**, а не в приложении.
* `[ГИПОТЕЗА]` Что достижимо при работающем traversal: чтение/удаление любого файла **того же тома** (медиа DCIM, `/XIAOYI/MASTER`, MISC/служебные, файлы обновления, если они на том же томе); запись — в любой каталог тома через `UploadML` (`/XIAOYI/MASTER/%s` + `..`). Переход между `M:`/`L:` отдельно не доказан.
* `[Статически]` Дополнительно (не traversal, а память): копирование пути в 32-байтовый буфер `0x22dac` без ограничения длины (`0x22e08 memcpy`) и `sprintf` в `0xc1514a60` без проверки размера — кандидаты на порчу памяти в файловом слое.

### (d) Read-only live-план (НЕ выполнялся; решение владельца)

1. Baseline: `GetFileInfo` с заведомо существующим путём `/DCIM/100YICAM/<файл>` → ожидается `{"code":200,…}`.
2. `GetFileInfo` с `"/DCIM/../DCIM/<файл>"` (нормализуемый эквивалент — проверка, что резолвер вообще работает с `..`).
3. `GetFileInfo` с `"/DCIM/../../<файл из корня тома>"` и `"..\\..\\<файл>"` (без ведущего `/`), в вариантах URL-кодирования `%2e%2e`, `%5c`.
4. Контроль: несуществующий путь → строка `no such file` (`0x6b8071`).
5. **Не отправлять** `DeleteFile`/`UploadML`/`StartMovieStream` с traversal-путями. При первом успехе — стоп, зафиксировать ответ.
6. Учесть: `GetFileInfo` может возвращать метаданные по индексу, а не открывать путь — тогда тест покажет только поведение резолвера.

## 4. Критика собственного вывода

1. `[Статически]` Потребитель очереди (задача, вызывающая callback из `msg+0x208`) не найден; вызов callback'ов выведен из литералов отправителей — сильное, но не абсолютное доказательство.
2. `[Граница]` FS open/резолвер не локализован — итоговый ответ «условно достижим» честен, но не закрывает вопрос. Для закрытия: (i) найти FS open и его обработку `..`; либо (ii) read-only живой тест по §3(d).
3. `[ГИПОТЕЗА]` Свойства FAT-резолва перенесены на камеру по аналогии; конкретный драйвер может быть строже.
4. `[Статически]` Текущий каталог тома и соответствие `M:`/`L:` не установлены — объём достижимого относительным путём не определён.
5. `[Проверено на камере: нет]` Живых проверок не было.

## 5. Воспроизведение

```sh
python3 evidence/rea-http-traversal-first-pass.py     # -> evidence/rea-http-traversal-first-pass.json
python3 evidence/rea-http-traversal-second-pass.py    # 15/15, 0 mismatches -> evidence/rea-http-traversal-second-pass.json
arm-none-eabi-objdump -D --start-address=0x22dac --stop-address=0x22e44 /tmp/m1elf/text.elf  # path_prepare
arm-none-eabi-objdump -D --start-address=0x3eae24 --stop-address=0x3eae30 /tmp/m1elf/text.elf # '/'->'\\'
arm-none-eabi-objdump -D --start-address=0x152e80 --stop-address=0x152eb8 /tmp/m1elf/text.elf # ML sprintf
arm-none-eabi-objdump -D --start-address=0x26c94 --stop-address=0x26cf8 /tmp/m1elf/text.elf   # queue message
```
