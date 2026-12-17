# REA HTTP TRAVERSAL 2, проход 1: от HTTP-callback до файлового объекта и асинхронной границы

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-46`), проход 1.
Входы — только чтение `derived/trusted/{text,rodata,data}.decompressed`; SHA-256 сверены с `MANIFEST.json`.
Метод: точные проверки слов/байтов `struct.unpack`, GNU `arm-none-eabi-objdump`, census `BL/B` и литералов.
Evidence: [`evidence/rea-traversal2-first-pass.json`](../evidence/rea-traversal2-first-pass.json), генератор [`evidence/rea-traversal2-first-pass.py`](../evidence/rea-traversal2-first-pass.py) — **13 проверок, 0 расхождений, exit 0**.
Предыдущие проходы: [REA_HTTP_TRAVERSAL_FIRST_PASS_RU.md](REA_HTTP_TRAVERSAL_FIRST_PASS_RU.md), [REA_HTTP_TRAVERSAL_SECOND_PASS_RU.md](REA_HTTP_TRAVERSAL_SECOND_PASS_RU.md).
Камера/прибор недоступны: всё `[Статически]`; runtime — `[ГИПОТЕЗА]` / `[Проверено на камере: нет]`.

---

## 0. Итог прохода 1

`[Статически]` Найден **асинхронный файловый менеджер**: HTTP-callback'и не вызывают `open()`/FS напрямую, а:
1. вызывают `path_prepare 0x22dac` (32-байтный буфер; ведущий `/`/`\` → `M:`/`L:`; относительный путь копируется **дословно**; `/`→`\`; **нет** проверки `.`/`..`, whitelist или запрета относительных путей);
2. формируют запрос `{path_ptr, size, type=3, code=200, completion_cb}`;
3. вызывают `0x34f41c` (submit) → `0x3533f0`, которая проверяет тип, находит **файловый объект** по индексу задачи (`0x113aa4` / `[c159d1c8]`), копирует 0x28 байт запроса в `[obj+0x18]` и для type=3 — **30 байт пути** в `[obj+0x114]`, ставит событие `500` (`[obj+0x2c]`) и флаг `1` (`[obj+0x108]`);
4. завершение — отдельный callback `0x241e8` (асинхронно).

`[Статически]` Путь с `..` передаётся в файловый объект **без проверки** (ни в `path_prepare`, ни в submit-границе). Сам **резолвер FS** (open/read/delete/rename) в пути callback'ов не найден: он исполняется в задаче, которой принадлежит файловый объект (индекс задачи из `[c159d1c8]`), либо в удалённом сервисе. Найден канал `MOVRMT` (network event table `0x528190`: id 0x32→`0x22350`, 0x33→`0x223dc`, 0x34→`0x225f8`, 0x35→`0x22404`; имена `NETWORK_EVENT_MOVRMT_RESPONSE/COMMAND/HTTP_REQ/SND_PUSH`) — вероятный remote file-service, но мост к конкретному open не доказан.

`[Статически]` **Вердикт pass 1:** traversal на уровне приложения **не блокируется**; достижимость FS-резолва с `..` — **условная**, резолвер вне разобранного пути (bounded-negative, не доказательство отсутствия).

---

## 1. path_prepare `0x22dac` (повторная проверка)

`[Статически]` Ключевые инструкции (побайтово в evidence):

```text
22db8  mov r1,#0x20            ; 32-байтный рабочий буфер (memset 0x18e000)
22dd4  ldrsb r0,[r7]           ; первый символ пути
22dd8  cmp r0,#0x2f            ; '/'
22ddc  cmpne r0,#0x5c          ; '\'
22de0  bne 0x22e14             ; относительный путь -> ветка verbatim
22df4  strb r0,[r5]            ; 'M'/'L'
22df8  mov r0,#0x3a; strb r0,[r5,#1]   ; ':'
22e04  add r0,r5,#2; memcpy    ; копия остатка абсолютного пути
22e18  mov r2,r4; memcpy       ; относительный путь копируется дословно
22e2c  loop: ldrsb; ...        ; замена '/' -> '\' (0x3eae24)
22e3c  str r5,[r6]             ; подготовленный путь обратно в сообщение
```

`[Статически]` `BL`-вызывающие `0x22dac` = ровно `0x242dc` (GetFile), `0x24674`, `0x24aec` (GetFileInfo) — подтверждён positive control. Внутри `0x22dac…0x22e44` **нет** сравнений с `0x2e` (`.`) — только ветка диска и замена слэша.

## 2. Асинхронный submit и файловый объект

`[Статически]` GetFile callback `0x24268`: после подготовки пути строит запрос в стеке (`0x243d8: add r0,sp,#0x2c; stm r0,{...}; 0x243e0: mov r0,#200; 0x243e8: ldr r0,[pc]@24454`) и вызывает submit:

```text
24414  ldrb r0,[r7,#0x28]      ; индекс/тип файлового объекта
2441c  bl 0x34f41c             ; submit(request)
24454  .word 0x000241E8        ; completion callback
```

`[Статически]` `0x34f41c` → `0x3533f0`:

```text
353400  cmpne r0,#3            ; тип запроса (path-copy только для 3)
353408  ... таблица по индексу задачи из [c159d1c8]
353434  ldrb r1,[r4,#0x1a0]    ; проверка «объект принадлежит этой задаче»
353444  mov r1,r5; add r0,r4,#0x18; mov r2,#0x28; bl memcpy   ; request[0x28]
353454  ldr r0,[r5,#0x0c]; cmp r0,#3
353460  ldreq r1,[r5,#4]; addeq r0,r4,#0x114; moveq r2,#30; memcpy   ; PATH, 30 байт
35346c  ... [r4+0x2c] vs 10000; 0x353bd0; [r4+0x2c]=500
3534a4  strb r0,[r4,#0x108]    ; flag=1 — задача должна обработать объект
```

`[Статически]` Итог: путь (включая `..`) попадает в `[obj+0x114]` дословно (30 байт), объект помечается событием `500`; обработка — в задаче-владельце (индекс из `[c159d1c8]`), вне HTTP-callback.

## 3. MOVRMT-канал

`[Статически]` Таблица `0x528190` (12-байтные записи `{id, handler, name}`):

| id | handler | name |
|---:|---|---|
| 0x32 | 0x22350 | `NETWORK_EVENT_MOVRMT_RESPONSE` |
| 0x33 | 0x223dc | `NETWORK_EVENT_MOVRMT_COMMAND` |
| 0x34 | 0x225f8 | `NETWORK_EVENT_MOVRMT_HTTP_REQ` |
| 0x35 | 0x22404 | `NETWORK_EVENT_MOVRMT_SND_PUSH` |

`[ГИПОТЕЗА]` Это канал remote file-service (HTTP → media/storage); конкретный open в его обработчиках не локализован (handler 0x223dc — логирующая ветка).

## 4. (a/b) Где FS open и как трактуется `..`

`[Статически]` Проверено:
* callbacks `0x24268/0x24ac4/0x24958/0x23fc8` **не вызывают** кандидаты FS-wrapper'ов `0x34f428/0x353928` (bounded negative; см. evidence);
* `path_prepare` и submit-граница не проверяют `..`;
* FS-ошибка «no such file» (`0x6b8071`) используется в коде списка файлов (литерал `0x152bcc`), т.е. FS-слой с ошибками существует, но вызов open в разобранном пути не найден.

`[ГИПОТЕЗА]` Резолвер — в задаче-владельце файловых объектов (media/FS task) или в удалённом MOVRMT-сервисе; там возможна нормализация `..` (типично для FAT/Windows-путей), но статически это не подтверждено. Реальные последствия (чтение/удаление/запись) **не доказаны**.

## 5. (c) Вывод

`[Статически]` Traversal **не блокируется на уровне приложения** (нет фильтра `..`, нет whitelist, относительные пути допускаются). Достижимость — **условная**: путь доставляется в файловый объект/MOVRMT-канал, но FS-резолвер не локализован. Претензии «можно прочитать/удалить/записать» остаются `[ГИПОТЕЗА]` до локализации open/delete в задаче-владельце.

## 6. Критика собственного вывода

1. `[Статически]` Bounded-negative по callbacks: проверены только прямые `BL` в окнах; FS может вызываться через косвенные callback'и задач/очередей.
2. `[Статически]` Идентификация `0x3533f0` как submit-границы основана на копировании запроса и установке события; семантика полей `+0x114/+0x108/+0x1a0` — `[ГИПОТЕЗА]`.
3. `[ГИПОТЕЗА]` MOVRMT — remote file-service; связь с FS open не доказана.
4. `[Статически]` Не разобраны задача-владелец файловых объектов и возможный coprocessor/ND1-образ; там и может находиться нормализация.
5. `[Проверено на камере: нет]` Ничего не проверялось.

## 7. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-traversal2-first-pass.py   # 13 checks, 0 fails, exit 0
arm-none-eabi-objdump -D --start-address=0x22dac --stop-address=0x22e44 /tmp/m1elf/text.elf  # path_prepare
arm-none-eabi-objdump -D --start-address=0x24268 --stop-address=0x244e0 /tmp/m1elf/text.elf  # GetFile callback
arm-none-eabi-objdump -D --start-address=0x3533f0 --stop-address=0x3534b0 /tmp/m1elf/text.elf # submit boundary
arm-none-eabi-objdump -s --start-address=0x528190 --stop-address=0x5281d0 /tmp/m1elf/rodata.elf # MOVRMT table
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
