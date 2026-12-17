# REA: лазейки per-attribute maxlen — доходит ли len>20 до `memcpy(sp+0x90)` в `0x150064` (проход 1)

Дата: 2026-10-25, Europe/Belgrade. Роль: teammate `gatt-trace-auditor`, team task `task-26` (фокус-продолжение `task-25`).
Входы — только чтение: `derived/trusted/{text,rodata,data}.decompressed`, SHA-256 сверены
(аудитор-свидетельство: [`rea-attlen-first-pass.json`](../evidence/rea-attlen-first-pass.json)).
**Прибор не подключён; BLE-команд не отправлялось.** Всё — `[Статически]`, `[Проверено на камере: нет]`.

Короткий ответ: **нет, len > 20 до `memcpy(sp+0x90, payload, len)` (0x1501b4) не доходит.** Максимум для
всех четырёх типов ATT-записи — **20 байт** (per-attribute `max_value_len`), и это подтверждено по байтам.
Ниже — разбор каждой лазейки.

---

## 0. Ключевое место: `allowed = 0x1dbb68(...)` для selector 8 = maxlen

`[Статически]` Функция `0x1dbb68` (первый аргумент — атрибут `r4`, второй `r1`); selector берётся
`0x1dbb70 ldrb r0,[r4,#3]` (attr+3), jump-table для selector 8 → ветка **`0x1dbbe0`**:

```
0x1dbbe0: 00 00 53 e3   cmp  r3,#0
0x1dbbe4: bc 00 d4 01   ldrheq r0,[r4,#0xc]
0x1dbbe8: be 00 d4 11   ldrhne r0,[r4,#0xe]
0x1dbbec: 10 10 94 e5   ldr  r1,[r4,#0x10]
0x1dbbf0: ...           b 0x1dbbb0  (allowed в r0)
```

`[Статически]` Во всех write-путях вызывающий передаёт **`r3=1`** ⇒ `allowed = u16 [attr+0xe]`.
Что лежит в `attr+0xc/+0xe/+0x10`, задаёт рантайм-билдер для selector 8 (`0x1da140–0x1da16c`):

```
0x1da140 ba 02 d4 e1  ldrh r0,[r4,#42]   ; struct+0x2a
0x1da144 ...          ldrh r1,[r4,#40]   ; struct+0x28
0x1da148 ...          cmp r0,r1 ; bcc error
0x1da164 bc 10 c5 e1  strh r1,[r5,#12]   ; attr+0xc = struct+0x28
0x1da168 be 00 c5 e1  strh r0,[r5,#14]   ; attr+0xe = struct+0x2a
0x1da16c 10 20 85 e5  str  r2,[r5,#16]   ; attr+0x10 = struct+0x2c
```

`[Статически]` А `struct+0x28/+0x2a` — это `max_value_len` записи таблицы:
`0x1f2748 b2 01 d4 e1 ldrh r0,[r4,#18]` (record+0x12 = +0x18 таблицы),
`0x1f2750 b0 03 cd e1 strh r0,[sp,#48]` (struct+0x28), `0x1f2754 b2 03 cd e1 strh r0,[sp,#50]`
(struct+0x2a); `0x1f2738 34 70 8d e5 str r7,[sp,#52]` (struct+0x2c=0).
Для всех write-записей таблица даёт `max+0x18 = 0x14` ⇒ **allowed = 0x14 = 20**.
`[Статически]` **MTU-зависимой ветки для selector 8 нет** — значение всегда из `attr+0xc/+0xe`
(при `r3=0`, напр. read-пути — `attr+0xc`, тоже maxlen). Гипотеза «allowed из MTU» **опровергнута**.

## 1. Таблица «лазейка → максимум len до 0x1501b4 → вердикт»

| лазейка | gate / адреса | max len до `0x1501b4` | вердикт |
|---|---|---|---|
| Write Request (`0x12`) | `0x1dcf60` → `0x1dd684`; `0x1dd6f0–0x1dd718`: `allowed=0x1dbb68(attr,handle,conn,1)`; `len>allowed` → status `0x0D`, return без callback | **20** | `[Статически]` 182 Б отклоняются |
| Write Command (`0x52`) | `0x1dd350` → `0x1dd3d0 bleq 0x1dd684` (тот же gate) | **20** | отклоняется |
| Prepare (`0x16`) + Execute (`0x18`) | prepare `0x1dd058` кладёт фрагменты в очередь (≤30 записей, сумма ≤512: `0x1dd108 cmp #30`, `0x1dd124 cmp ip,#512`); execute `0x1dd1d8`: `0x1dd20c bl 0x1dbb68`, `0x1dd210 ldrh offset=[rec+2]`, `0x1dd218 cmp offset,allowed; bhi` → `0x0D`; `0x1dd22c cmp offset+chunk,allowed; bgt` → `0x0D`; иначе `0x1dd254 bl 0x1dd748` (суммарная длина ≤ allowed) | **20** | `[Статически]` 182 Б не собрать: execute режет по `allowed=20` |
| Signed Write (`0xd2`) | `0x1dd3dc`: attr perm bit0, `[conn+0x138]` bit2, CSRK 16 Б (`conn+0x154`), CMAC `0x1f0928`/`0x1f0988`, счётчик `conn+0x164/+0x168`; строит событие `0x1f0102`; `0x1dd548` → `0x1dd5d0 0x1dd350(...,0xd2,...)` → `0x1dd684` → **тот же gate** | **20** | `[Статически]` отдельной лазейки нет; >20 отклоняется |
| Другие producer'ы `0x200102` | литерал `0x00200102` в `.text` ровно один — `0x28154` (producer `0x28410`, очередь `c14e1248`); значение приходит из того же GATT-write | **20** | иных источников нет |

`[Статически]` Signed Write: `0x1dd4b4–0x1dd4f4` собирает буфер (opcode `0xd2`, handle, значение длиной `r7`,
18/16-байтные подписи), `0x1dd514 strh r0,[r5,#0x2c]` — длина `r7+3`, `0x1dd530 bl 0x1d5000`, далее в
`0x1dd548`: `0x1dd5bc ldrh r1,[r5,#0x2c]; r3=r1-3` → `0x1dd5d0 bl 0x1dd350` — то есть значение попадает в
общий обработчик write command, а не напрямую в callback. Поэтому len>20 (даже без учёта 12-байтовой подписи)
всё равно отсекается gate'ом.

## 2. Что было бы при достижении (для полноты)

`[Статически]` `0x150064`: `push {r4,r5,r6,r7,sl,fp,lr}; sub sp,#0xc4`; буфер `sp+0x90`;
`0x1501a8 ldr r2,[r5,#0x24]` (len), `0x1501ac ldr r1,[r5,#0x1c]` (ptr), `0x1501b4 bl 0xedfe0` (memcpy).
Безопасная зона 52 Б; при len>52 перезаписывались бы saved `r4..fp` (52–75), saved `LR 0x150064` (76–79),
кадр/`LR` функции `0x14e3ac` (140–147) — то есть stack smash. **Но этот путь недостижим** из-за maxlen=20.

## 3. Границы и что осталось

* `[Статически]` Гейт `0x1dd684` проверяет длину ровно против `allowed`; truncation/ignore нет — только полная
  запись или `0x0D`.
* `[Статически]` Prepare-очередь допускает суммарно 512 Б и 30 фрагментов, но **execute** сверяет
  `offset+chunk` с `allowed=20` — суммарная длина в callback не может превысить 20.
* `[Открыто, не влияет на вывод]` семантика бита `[conn+0x138]&4` в signed-write (похоже на «security enabled»)
  и возможность пройти CMAC при нулевом CSRK; даже при успехе gate режет >20.
* `[Проверено на камере: нет]` — live-проверка не выполнялась; прибор не подключён.

## 4. Критика собственного вывода

1. Главный вывод держится на цепочке «selector 8 → `attr+0xe` → struct+0x2a → record max_value_len → 0x14».
   Все звенья прочитаны по инструкциям и совпадают с билдером `0x1f2730–0x1f2754`; альтернативной записи
   `attr+0xe` для selector 8 в билдере не найдено.
2. Signed-write не трассирован до конца в части CSRK/CMAC (проверки прочитаны, но не доказано, что при
   нулевом CSRK верификация не проходит) — на длину это не влияет.
3. `[ГИПОТЕЗА]` иные пути записи значения в event `0x200102` (не через ATT write) не найдены по переписи
   литерала `0x200102`, но косвенные producer'ы (DMA/внутренние API) не исключены полностью.
4. `[Проверено на камере: нет]` — только статика.
