# Родство ядра YI M1 с T-Kernel: сравнение первичных исходников

Дата: 17 октября 2026. Ограниченный статический анализ и host-контроли. Камера недоступна и не использовалась.

## Установленный результат

Сходство перестало быть выводом из одной строки или общей терминологии TRON. Согласованы **14 групп признаков из нескольких независимых подсистем**: startup, packet ABI, ошибки, создание/запуск задач, инициализация TCB, dormant reset, layout и специальные ветви ready queue, bitmap helpers, timer event и callback dispatch. Их совокупность даёт сильное свидетельство родства с семейством **T-Kernel, особенно веткой μT-Kernel**.

Однако ни T-Kernel 2.02.00 из проверенного repository commit, ни текущий μT-Kernel 3 из другого commit не являются установленным точным исходником прошивки. Найдены существенные различия ABI, masks, размещения контекста, поиска bitmap и timer event. **Точная версия, исторический исходный пакет и vendor-порт не определены.** Родство исходного алгоритма значительно лучше подтверждено, чем точный номер версии или пригодность готового board port.

Первичный локальный release note `research/YI-M1-firmware-3.2-int/3.2-int/Firmware v3.2-int_Release Note.txt:6–14` указывает 3.2-int `09/05/2018` и 3.1-int `12/19/2017`; month/day подтверждён второй датой. Factory 3.2-int относится к 5 сентября 2018 года; наличие дат 2016 у камеры/IPL не переносится на это ядро. Сравниваемый μT-Kernel 3 — поздний родственник: например его `kernel/tstdlib/bitop.c:9` явно указывает release 2019/12/11, а HEAD содержит и последующие изменения. Его точные алгоритмические совпадения свидетельствуют об общей линии реализации, не о том, что camera binary собран из позднего HEAD. Установить μT-Kernel 2.00.00 или иной исторический fork без его исходников сейчас нельзя.

## Входы и проверяемость

Два официальных upstream checkout предоставлены родительской задачей; исходники прочитаны непосредственно, не заменены пересказами:

| Репозиторий | Commit | Проверенный local checkout |
|---|---|---|
| [tron-forum/tkernel_2](https://github.com/tron-forum/tkernel_2/tree/5778f619bdb354443551888dc2e9aa191e684da8) | `5778f619bdb354443551888dc2e9aa191e684da8` | `/private/tmp/yi-m1-upstream-tkernel2` |
| [tron-forum/mtkernel_3](https://github.com/tron-forum/mtkernel_3/tree/3a838a7e44bdf28f33d401f2b9202bde424047f1) | `3a838a7e44bdf28f33d401f2b9202bde424047f1` | `/private/tmp/yi-m1-upstream-mtkernel3` |

`tkernel_2/README.md` называет опубликованный source T-Kernel 2.02.00, release 2015. Заголовки и license notices upstream сохранены. Они не скопированы в MIT `firmware/`; временная host-компиляция использует original `bitop.c` непосредственно из checkout. README текущего μT-Kernel 3 указывает T-License2.2, конкретный сравниваемый `bitop.c` сохраняет собственное notice T-License2.1; report не подменяет эти notices и не даёт заключения об условиях распространения производного порта.

Firmware inputs:

- `derived/factory-sequential/text.decompressed`: 4 445 304 bytes, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`.
- `derived/factory-sequential/rodata.decompressed`: 5 703 196 bytes, SHA-256 `128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea`.

Модель `sequential-zero-ring-v1`, equivalence hardware decoder остаётся unverified. VMA `.text` переводится в **decoded-file offset** вычитанием `0x2000`, `.rodata` — `0x43F800`. Ниже raw bytes относятся к этим распакованным файлам, не к compressed container.

```sh
python3 open-firmware/tools/compare_tkernel.py
# checkout paths можно явно задать --tkernel2 PATH --mtkernel3 PATH
```

Скрипт строго проверяет commits и firmware SHA, сохраняет SHA каждого сравниваемого исходника. `evidence/tkernel-upstream/manifest.json` фиксирует inputs, paths, hashes, commits и ограничения. `mapping.json` содержит каждую выбранную source-line pair и exact opcode anchors с VMA/file offsets, inline names/pointers, descriptor и mask. `helper_positive_controls.json` сохраняет 596 проверенных векторов и bounded corner case; `verification.log` — результат.

Исходные строки выбраны аналитиком по смыслу. Проверка raw opcodes, hashes, полей и helper-векторов механическая; она не превращает смысловое сопоставление C с ARM в автоматическое доказательство identity. Скрипт не компилирует целиком исходное ядро и не заявляет byte-equivalence kernels.

## Матрица source-line ↔ firmware

Обозначения `TK2` и `μTK3` относятся строго к указанным commits. В `mapping.json` есть полные ссылки на конкретные строки GitHub и source SHA. Ниже приведены краткие anchors; все offsets в скобках — decoded `.text`.

| Признак | Первичный исходник | Factory anchors | Проверенный вывод и граница |
|---|---|---|---|
| 1. Порядок startup | TK2 `kernel/tkernel/src/tkstart.c:87–128`; μTK3 `kernel/tkernel/tkinit.c:29–70` | `0x198970` (`0x196970`) `30ff2fe1` BLX callback; `0x198978` `8bb2f9bb` negative-error path | 15 inline labels повторяют TK2 order с одним отсутствующим `resource_group`. Generic TRON API сам по себе такого порядка и диагностических labels не требует. μTK3 позднее разделяет startup иначе. |
| 2. Создание initial task | TK2 `tkstart.c:29–54` | `0x198A44` (`0x196A44`) `18a9f9eb` BL `0x2EAC`; `0x198A50` `0010a0e3` r1=0; `0x198A54` `b4a9f9eb` BL `0x312C`; negative checks | Создать ID, стартовать с argument0, проверить ошибки, force-dispatch: согласованная последовательность. Это source-family fingerprint, не доказательство exact compiler/build. |
| 3. Packet ABI | TK2 `include/tk/syscall.h:226–241`; μTK3 `include/tk/syscall.h:173–188` | `0x2EB4` `041095e5` attr+4; `0x2EC8` priority+12; `0x2ED8` stack+16; `0x2F00` (`0xF00`) `1c609505` buffer+28; descriptor rodata+`0x114` | Первые5words общие. Factory shape `exinf,attr,entry,priority,stack,name[8],bufptr` ближе micro branch. У TK2 после stack идут sstksz/stkptr/uatb/lsid/resid и name позже. Текущий μTK3 совпадает по +28 только при определённой layout-конфигурации; её совместимость с attr mask ниже опровергнута. |
| 4. Представление ошибок | TK2 `include/tk/errno.h:27–50`; μTK3 `include/tk/errno.h:68–97` | `0x2EC0` `0a00e013` =−11; `0x2F08` `1000e0e3` =−17; `0x2F1C` =−33; `0x2F50` =−34; `0x31B8/BC` =−41/−42 | Factory использует плоские числа. μTK3 имеет ровно такой режим при `TK_SUPPORT_SERCD=false`; TK2 main-code сдвигается на16 и даёт другие значения. Общность номеров слабее, совпадение всего encoding и conditional error path сильнее. |
| 5. Создание TCB и один stack | TK2 `task_manage.c:76–173`; μTK3 `kernel/tkernel/task_manage.c:56–112` | `0x2F30` free-list; `0x2F5C` exinf→TCB+0C; `0x2F70` entry→+14; `0x2F80` priority−1→+20; `0x2F88` stack top→+6C; `0x2F90/94` mode=1; `0x2F9C` `670200eb` dormant | Последовательность практически соответствует micro single-stack creator. TK2 добавляет resource group, user/system stacks, task space. Factory предварительно требует stack≥256 и отдельное user-buffer alignment; текущий μTK3 validation другой. |
| 6. Статический TCB pool | TK2 `task.c:60–98`; μTK3 `kernel/tkernel/task.c:43–76` | `0x3914` (`0x1914`) `0c1080e8` queue+ID; `0x3924` state0; `0x3928` wrdvno=id по+64; `0x392C` stride0x74; `0x3930` limit500 | Static free TCB loop и rendezvous-number initialization совпадают с micro вариантом. TK2 запрашивает параметры, выделяет pool, initializes SVC locks. Factory limits/stride являются наблюдёнными vendor/config данными, не общими default upstream. |
| 7. Dormant reset | TK2 `task.c:106–139`; μTK3 `kernel/tkernel/task.c:84–108` | `0x3944` `2310c0e5` state8; `0x394C/50` startup priority→base/current; `0x3960` sysmode restore; `0x396C` `0310c1e3` clear2bits; `0x3978` clear3words | Совпадает характерная совокупность reset-полей, особенно micro sequence без TK2 расширений. Значения внутренних TS_DORMANT8/TS_READY1 согласуются с обоими `task.h`; публичный TTS_DMT16 сюда не переносится. |
| 8. Task-start state machine | TK2 `task_manage.c:244–265`; μTK3 `task_manage.c:190–211` | `0x31AC` (`0x11AC`) compare8; `0x31B8/BC` conditional−41/−42; `0x31CC/D0` startarg/exinf; `0x31D8` `f40100eb` make_ready | Dormant→setup args→ready; nonexist отличается от другого state. Здесь C-state machine и порядок наблюдённых stores/call совпадают, exact TCB offsets остаются vendor ABI. |
| 9. RDYQUE layout | TK2 `ready_queue.h:43–69`; μTK3 `ready_queue.h:40–78` | `0x38B4` NUM_PRI32; `0x38DC` null+104; `0x38E0` klocktsk+10C; `0x38E4` bitmap+108 | При 32-bit INT/pointer, QUEUE8 и 32 priorities upstream fields предсказывают **все offsets**, включая специально добавленный null после heads. Это существенно специфичнее generic priority FIFO. |
| 10. FIFO и kernel-lock выбор | TK2 `ready_queue.h:100–117`, `task.h:103–106`; μTK3 `ready_queue.h:109–128`, `kernel/knlinc/kernel.h:79–80` | `0x39D4/DC/E4` tail links; `0x39F4` `020010e3`; `0x39F8` pointer+10C; `0x3A08` update min | bit1 factory соотносится с micro `klocked`, а pointer+10C — с `klocktsk`, ранее нейтрально названным preferred pointer. TK2 имеет перед lock bits дополнительный nodiswai bit и другую упаковку. Термин теперь source-supported inference. |
| 11. Удаление ready/klockwait | TK2 `ready_queue.h:147–176`; μTK3 `ready_queue.h:162–185` | `0x3A50/54` test/clear bit0; `0x3A74` BitClr; `0x3A84` width32−priority; `0x3A90` relative search; `0x3A98` add priority; `0x3A9C` empty32 | Включая нетривиальный shortcut lock-wait queue, это совпадающий алгоритм. Текущий μTK3 при 32 priorities использует word fast-path, factory вызывает byte helper: source-family согласован, implementation revision отличается. |
| 12. Побайтовые bit helpers | TK2 `lib/libsys/src/bitsearch1.c:28–106`; μTK3 `kernel/tstdlib/bitop.c:36–116` | `0x53B0..0x5404` negative guard/set/clear; `0x544C/50/58` shift, truncateUB, loop; `0x546C` initial offset&7 | μTK3 byte algorithm совпадает до редкого zero-mask corner behavior; TK2 использует word binary search. 596 source/raw-helper controls ниже подтверждают различимость. Это наиболее специфичный отдельный fingerprint данного сравнения. |
| 13. Event ABI и expiry callback | TK2 `timer.h:71–78`, `timer.c:175–215`; μTK3 `timer.h:50–69`, `timer.c:146–184` | `0x41EC` time.low+8, `0x41F4` high+12; `0x422C` callback+10; `0x4234` arg+14; `0x4238` BLX; `0x4248` loop | Factory event24 bytes/time64 совпадает с TK2 TMEB; μTK3 event использует ABSTIM=UW32, callback+0C,arg+10, и не совпадает. Factory current64 +=1; просмотренный handler не содержит TK2 time-slice/accounting. Длительность физического tick не доказана одним increment1. |
| 14. Timeout contract | TK2 `timer.c:125–138`; μTK3 `timer.c:97–109` | `0x4148/4C` callback/arg; `0x4150` timeout−1; `0x4154/58` self-links; `0x4174` add1; `0x4178/80` time64 | Общая особенность: infinite timeout сохраняет detached/self-linked event, прочие вставляются упорядоченно. Factory считает current64+signed timeout+1; TK2 добавляет adjust_time(), μTK3 — TIMER_PERIOD, но уже event32. Ни один текущий source не переносится буквально. |

В full JSON первая startup row также содержит отдельные create/start anchors; compact matrix разносит эти независимые детали в строки1–2 и объединяет timer event/handler в строке13. Число JSON-групп остаётся14.

## Точные структуры и data anchors

Initial descriptor `.rodata` VMA `0x43F914`, decoded offset `0x114`, 32 bytes:

```
00000000 01000000 f0520000 1e000000
00040000 696e6974 74736b00 00000000
```

Он задаёт exinf0, attr1, entry52F0, priority30, stack1024, inline `inittsk\0`, buffer0. Factory creator действительно читает buffer на+28 при bit0x20. Два name words присутствуют в descriptor; просмотренный creator их не копирует. Это позволяет обсуждать compatible packet shape, но не доказывает работу object-name API.

Literal invalid-mask: VMA `0x32FC`, decoded offset `0x12FC`, bytes `defcffff` = `0xFFFFFCDE`. Complement allowed-mask = **0x321**, т.е. bits0,5,8,9; прочие attributes отвергаются через TST и−11. Это согласуется с HLNG=1, USERBUF=0x20, RNG3 mask0x300 из micro family и объясняет последующее BIC0x300 при записи attr. Но factory не принимает DSNAME0x40 или μTK3 high16 TA_EXTEND.

RDYQUE при NUM_PRI32:

```
+000 top_priority (4)
+004 heads[32]   (32 × 8)
+104 null       (4)
+108 bitmap     (4)
+10c klocktsk   (4)
```

Все поля имеют прямые accesses в factory initialization/insertion/deletion. Именно null после массива обеспечивает upstream idiom `tskque[top_priority].next == NULL` при top_priority32. Это source-supported назначение структуры, а не guessed общий массив указателей.

## Positive controls и границы bit-helper replay

`compare_tkernel.py` компилирует **original** μTK3 `kernel/tstdlib/bitop.c` с temporary type shim (32-bit W,8-bit UB,BIGENDIAN0, три function macros). Отдельный собственный bounded interpreter исполняет только Capstone-decoded factory instructions `0x53B0..0x5490`, без чужого kernel code или камеры. Модель памяти ограничена4 bytes bitmap; push не моделирует stack, return завершает helper; signed сравнения проверяются на небольших offsets/width, без overflow. Это не общий ARM emulator.

596 safe controls:32 set/clear vectors,528 single-bit searches с start≤bit,32 empty searches и 4 negative-argument guards. Все совпали по output bitmap/relative result с upstream host functions и независимым математическим ожиданием. Проверены byte boundaries7/8,15/16,23/24,bit31, min-first semantics и−1 search result.

Особый negative control: bitmap `01000000`, offset1,width7. Factory helper выполняет не завершающийся в пределах1000 steps цикл `0x5448..0x5458`: ненулевой byte содержит только bit ниже start, восьмибитная маска становится0. Исходный μTK3 содержит такой же `while(1)`/UB-mask путь; отдельный host child не завершился за 0.4 s и был остановлен timeout. Это специфичное общее поведение повышает убедительность algorithmic lineage. Мы не запускаем этот вектор на камере и не утверждаем реальное зависание её штатного scheduler: просмотренный caller запускает scan после удаления минимального приоритета, так что ниже start битов быть не должно.

TK2 negative control дан исходником: его `BitSearch1_w` маскирует нижние биты и использует32-bit binary search; такое поведение и machine structure отличаются. Он не служит «ещё одним подтверждением того же exact source».

## Опровержения слишком сильной идентификации

1. **Точный TK2 source исключается наблюдаемым ABI**: error representation, expanded packet, resource group startup, dynamic TCB allocation, nodiswai lock-bit placement и timer/accounting logic отличаются. Возможность vendor fork с изменениями не исключена, но это уже не identification конкретного commit.
2. **Точный μTK3 config тоже не установлен**. Текущий T_CTSK добавляет name только при USE_OBJECT_NAME; тогда creator принимает DSNAME0x40. Factory имеет name-sized gap и buffer+1C, но DSNAME отвергает. Простым переключением USE_OBJECT_NAME нельзя одновременно получить обе наблюдённые особенности данного текущего source. Текущий TA_EXTEND также отличается от строгого factory mask.
3. **TCB layout нельзя переносить из μTK3**: current `kernel/knlinc/kernel.h:67` располагает CTXB сразу после entry, factory context pointer расположен+0x70 в конце 0x74byte TCB. Совпадение назначения полей не означает binary compatibility.
4. **Time event μTK3 несовместим по ширине**: ABSTIM32 против factory time64. TK2 ближе по TMEB layout, но runtime timer-period/time-slice logic другой.
5. **Точная версия не следует из startup order**. 15 callbacks, имена и порядок могут сохраняться в нескольких исторических версиях/forks. Поздний μTK3 source фиксирует сохранённое родство, не историческое происхождение каждого machine byte.
6. **Board port не определяется family name**. MMIO, interrupt controller, hardware timer, cache/MMU setup и system ABI остаются отдельными зависимостями. ARM dispatcher сравнивается родительской задачей отдельно.

Word frame+0x30 механически восстанавливается через промежуточный IP и записывается в RAM `0xC15CB6D8` до окончательного r12 restore из+0x44; независимый [ARM port report](TKERNEL_ARM_PORT_RU.md) сопоставляет его логическую роль с task/context mode в ARM upstream. Поэтому это слово корректно именовать `context_mode`, сохраняя exact offset и bytes, а не обещать нулевой final r12. Данный source-family report не подменяет отдельную проверку ARM dispatcher и не определяет неизвестные frame words.

## Значение для open firmware

Теперь есть первичные открытые реализации подходящих механизмов, а не только guessed task API names. Практически полезен поиск исторической micro ветки и сравнение allocator/wait/semaphore/eventflag/mutex/ISR контрактов по тем же exact anchors. Для собственного ядра уже проверенные packet/state/queue/context contracts дают foundation; для адаптации upstream необходимы отдельный выбор лицензии и реальный board port, а затем reproducible compile/emulation tests.

Из этого анализа нельзя объявлять «готовую опенсорс-прошивку», «ядро уже портировано» или «µITRON4.0 окончательно определён». Корректный новый результат — **сильное, многопризнаковое source-family matching с локализованными различиями и воспроизводимыми controls**.
