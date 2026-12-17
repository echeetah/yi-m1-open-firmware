# REA-кросс-проверка C2, проход 2 (task-68): исключение read-NAND через DIAG, вердикт

Дата: 2026-10-25. Роль: `confirm-body-auditor`. Read-only, офлайн, статика; **live не выполнялось**. Продолжение [прохода 1](REA_DIAG_NAND_READ_CROSSCHECK_FIRST_PASS_RU.md). Вход: `derived/trusted/text.decompressed` (SHA `d4473ea2…df65`); objdump 2.46.1 + Capstone 5.0.7. **Прибор не подключён: всё `[Статически]`; `[Проверено на камере: нет]`.**
Evidence: [`evidence/rea-diag-nandread-x-second-pass.json`](../evidence/rea-diag-nandread-x-second-pass.json), генератор [`evidence/rea-diag-nandread-x-gen.py`](../evidence/rea-diag-nandread-x-gen.py).

---

## 0. Итог прохода 2

`[Статически]` **Ответ: bounded-negative.** DIAG-канал (USB MS mode 4, CDB `0xF8`, data-фаза) **не имеет команды чтения произвольной NAND-области**:
1. NAND-чтение (`0x30`) реализовано только в низкоуровневом драйвере `0x8360…` (`0x8e60–0x8e70`), и его вызывающие — `0x8b38/0x9608/0x9bc8/0x9f7c/0xa620/0xb038/0xbf60/0xc2c4` (updater/PTBL/boot-пути), **ни одного из DIAG-диапазона `0x108000–0x10bc00`**.
2. DIAG-интерпретаторы (`0x10bab4` — 65 команд; `0x10aa7c`/`0x10afac`/`0x10b558` — ещё три набора) вызывают только RAM-хендлеры: запись параметров/регистров (`0x108cfc`, `0x108dc4`, `0x108e10`, `0x108e60`, `0x108ec4`), `return 0` (`0x108d20/28/30`), DIAG/FORMAT (`0x108d38`) и сервисные переходы `0x124xxx`.
3. В кадре DIAG нет поля NAND-адреса: `[2..3]` — длина кадра (16-бит), 32-бит поле — значение команды; аргументы хендлеров — RAM-указатель (`r7`) и длина (`sl`) через VM-adapter `0x3f175c`.
4. `(c)` «точные CBW/CDB/кадр байты» для read-NAND **не применимо** (команды нет); если бы существовала, она по определению была бы read-only (CDB `0xF8`/`0x50..0x55` — vendor-команды; в трассированном коде data-in для DIAG не найден вовсе).
5. `(e)` live не выполнялось и не требуется: чтение NAND через DIAG статически не поддержано; «slack» FIRM-раздела этим каналом не прочитать.

---

## 1. (c)+(d) Почему «нет»: доказательство исключения

`[Статически]` Метод: полная BL-карта `.text` (однопроходный скан всех `bl #addr`), затем фильтр callers NAND-read entry-точек и проверка, попадают ли они в DIAG-диапазон.

| entry | fstart | callers (полный список) | есть ли в `0x108000–0x10bc00`? |
|---|---|---|---|
| `0x8360` (NAND low-level, read/erase/program) | `0x8360` | `0x8b38, 0x9608, 0x9bc8, 0x9f7c, 0xa620, 0xb038, 0xbf60, 0xc2c4` | **нет** |
| `0x9ba8`→`0x9c00` (public NAND dispatch) | `0x9ba8` | `0x9c60` (внутренний) | нет |
| `0x9c30`/`0x9c90` (обёртки драйвера) | `0x9c00` | `0xa81c, 0xa838, 0xaf48, 0xb6d4, 0x235910, 0x235c24, 0x235c84` | нет |
| `0x2358f0` (PTBL read) | `0x235800` | `0x235108` (updater) | нет |
| `0x312278` (транспорт в NAND-подсистему) | `0x31225c` | `0x29070, 0x2de2c, 0xf4a30, 0x10f358, 0x10f410, 0x317298, 0x3172f4, 0x323bb8` | **нет** (ближайшие — `0x10f358/0x10f410` из updater-обвязки, но это не DIAG-интерпретатор и не хендлер; они в `0x10f3xx` — маршрут PTBL/teст) |

`[Статически]` Positive control (тот же метод находит заведомо существующее): read `0x30` @`0x8e60–0x8e68`; erase `0x60/0xd0` @`0x6948` и `0x6c5c`; program `0x80` @`0xb6e0`/`0xbcb8`. ⇒ отсутствие вызовов NAND-read из DIAG — не артефакт поиска, а фактический граф вызовов.

`[Статически]` Дополнительно: даже гипотетическая «read»-команда должна была бы вернуть данные хосту. Для этого нужен data-in путь (CSW flags/фаза данных). В трассированном DIAG-транспорте data-фаза используется **только на приём** (bulk-out → `table0[0]`, `0x30c110`), а CSW формируется без полезной нагрузки (`0x30bf70–0x30bf94`, residue/status=0). Data-in для DIAG не найден ⇒ даже при наличии NAND-чтения внутри, канал не отдал бы данные наружу без отдельного пути.

---

## 2. Какие команды DIAG «читают» (по смыслу), но не NAND

`[Статически]` Хендлеры DIAG-интерпретатора `0x10bab4` (таблица ~65 команд, jump-base `0x10baf0`):
* `0x108cfc` — чтение параметра/регистра (`0x113b1c`) и запись в `[c14ca47b+0x14]` (глобальный параметр);
* `0x108d20/0x108d28/0x108d30` — `mov r0,#0; bx lr` (пустые/поддержка);
* `0x108d38` — DIAG/FORMAT: `strcmp` c `"DIAG"`/`"FORMAT"` (`0x1090cc/0x1090d4`), `strcpy` в prefs `c14039a8` (35 Б) и `commit` `0xf4b6c` (см. task-54);
* `0x108dc4/0x108e10/0x108e60/0x108ec4` — set-параметры (`memcpy` с clamp 32/34 + commit);
* `0x108eb0..`/`0x109048..` — переходы в `0x124xxx` (сервисные функции; BL-карта не показывает в них NAND-read).
⇒ Эти команды читают/пишут **RAM/регистры/строки конфигурации**, не NAND; «читают данные» они возвращают не хосту, а транслируют в глобальные параметры или в prefs.

---

## 3. (e) Итог и границы

`[Статически]` **DIAG-каналом нельзя прочитать произвольную NAND-область** (включая «slack» раздела FIRM): нет read-NAND-команды с адресом в кадре; NAND-read-примитив `0x8360`/`0x30` доступен только update/boot-драйверу; data-in для DIAG не найден.
`[ГРАНИЦА]` Ограничения вывода:
1. Исключение основано на **прямых** BL-вызовах; косвенные (`mov pc,rX`, таблицы `0x105b30/0x106xxx/0x107xxx`, jump `0x124xxx`) полностью не перебраны — теоретически возможен скрытый путь, но в статическом графе его не видно.
2. Семантика 32-бит поля кадра для всех типов не доказана; для трассированных типов (0x1b00|opcode → DIAG-интерпретатор) оно не адрес NAND.
3. Data-in фаза DIAG не прослежена до конца (CSW/чтение хостом); если бы существовал невидимый путь чтения NAND, он должен был бы использовать отдельный транспорт — не найден.
4. Не эмулировалось; live не выполнялось (и не нужно для отрицательного ответа). `[Проверено на камере: нет]`.

---

## 4. Критика собственного вывода

1. «Bounded-negative» — корректная формулировка: статически не найдено, но абсолютность невозможна без полного перебора косвенных переходов и/или live-наблюдения; в отчёте это явно ограничено.
2. Read-команда `0x30` идентифицирована по MMIO (`strh r0,[r5,#0x18]` при базе `0x21801000`), а не по документации; но это согласуется с прошлыми проходами (read ID `0x90`/read `0x30`).
3. Хендлеры `0x108dc4/0x108e10/0x108e60/0x108ec4` классифицированы как set-параметры по коду (memcpy+commit); полный разбор всех 65+ хендлеров не делался — часть может быть «get», но не NAND.
4. Отсутствие data-in для DIAG — сильный аргумент, но он основан на трассированном транспорте (`0x30c110`/CSW); отдельные подкоманды `0x50/0x51` могли бы иметь иной режим — не доказано.
5. `[Проверено на камере: нет]` — всё статическое; USB/NAND не наблюдались.

## 5. Воспроизведение

```sh
arm-none-eabi-objdump -D --start-address=0x31015c --stop-address=0x3102a0 /tmp/m1elf/text.elf  # кадр/ветки
arm-none-eabi-objdump -D --start-address=0x10bab4 --stop-address=0x10bc00 /tmp/m1elf/text.elf  # DIAG-интерпретатор/хендлеры
arm-none-eabi-objdump -D --start-address=0x8e40 --stop-address=0x8e80 /tmp/m1elf/text.elf    # NAND read 0x30
arm-none-eabi-objdump -D --start-address=0x30be54 --stop-address=0x30c030 /tmp/m1elf/text.elf # CBW/CDB/CSW
python3 - <<'EOF'
import capstone
from collections import defaultdict
text=open('derived/trusted/text.decompressed','rb').read(); TB=0x2000
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
BY={}; callers=defaultdict(list)
for off in range(0,len(text)-3,4):
    a=TB+off
    try: g=next(md.disasm(text[off:off+4],a))
    except StopIteration: continue
    if g.size==4: BY[a]=g
for a,g in BY.items():
    if g.mnemonic.startswith('bl') and g.op_str.strip().startswith('#'):
        try: callers[int(g.op_str.strip()[1:],16)].append(a)
        except: pass
print('callers 0x8360:',[hex(x) for x in callers[0x8360]])
print('callers 0x2358f0:',[hex(x) for x in callers[0x2358f0]])
EOF
python3 evidence/rea-diag-nandread-x-gen.py
```
