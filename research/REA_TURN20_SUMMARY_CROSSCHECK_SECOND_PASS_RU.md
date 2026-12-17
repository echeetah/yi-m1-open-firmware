# REA Turn20, кросс-проверка 3 — проход 2: независимая перепроверка сводной таблицы (objdump + симуляция кадра)

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-114`, проход 2; в `task-111` не подглядывал).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1** — 12 окон; плюс независимая симуляция записи payload'а в 0x28-байтный кадр и сверка raw-слов; Capstone только для разрешения литералов.
Камера/прибор не использовались, на камеру ничего не отправлялось.
Evidence: [`evidence/rea-turn20-summary-x-second-pass.json`](../evidence/rea-turn20-summary-x-second-pass.json), генератор [`evidence/rea-turn20-summary-x-second-pass.py`](../evidence/rea-turn20-summary-x-second-pass.py) — **27 проверок, 0 расхождений, 12 окон**.
Проход 1: [REA_TURN20_SUMMARY_CROSSCHECK_FIRST_PASS_RU.md](REA_TURN20_SUMMARY_CROSSCHECK_FIRST_PASS_RU.md), [`evidence/rea-turn20-summary-x-first-pass.json`](../evidence/rea-turn20-summary-x-first-pass.json).

---

## 1. Итог перепроверки (27/27, 0 расхождений)

| Группа | Проверки | Итог |
|---|---|---|
| `push` трёх примитивов (`0x155f88`, `0x1562a0`, `0x156378`) | 3 | OK |
| sink'и: SMS `dst=sp+4`, RCMF `dst=sp`, RCD `dst=sp+1` (+`bl 0x18dbb0`) | 3 | OK |
| эпилоги: `0x376e4`, `0x10158c`, `0x799ac`, `0x124548`, `0x1134bc` | 5 | OK |
| SMS требует все три ключа (`0x156088-0x156098`) | 1 | OK |
| арифметика offsets/filler/high byte: 32@`0x24`, 28@`0x1c`, 23@`0x18` | 3 | OK |
| симуляция кадра: payload → `pc=0x232748`, high byte `0x00` | 3 | OK |
| кандидаты `0x232748/0x323c78/0x2334d4/0x2334f4` = `b .`, low3 без forbidden | 4 | OK |
| `0x226350` исключён (0x22); `b .` в `.text` = 55 | 1 | OK |
| request-line 128/90/83 ≪ 4086 | 1 | OK |
| `r0` легитимен (0/-1 из эпилога) | 1 | OK |
| positive control: raw-слово push SMS совпало с `.text` | 1 | OK |
| JSON/филлеры 32/28/23 согласованы с проходом 1 | 1 | OK |

## 2. Подтверждённая сводная таблица

| | **StartMovieStream** | **RCMFAdjust** | **RCDShootCntSet** |
|---|---|---|---|
| handler / ключ | `0x155f88` / `ViewSize` | `0x1562a0` / `Operation` | `0x156378` / `Cnt` |
| **len значения** | **35** | **31** | **26** |
| filler → адресные байты | 32×`A` → `[32..34]` | 28×`A` → `[28..30]` | 23×`A` → `[23..25]` |
| `push` (слов) | `{r1,r2,r3,r4,r5,r6,r7,sl,fp,lr}` (10) | `{r1,r2,r4,r5,r6,r7,sl,lr}` (8) | `{r1,r4,r5,r6,r7,sl,lr}` (7) |
| sink `dst` | `sp+4` | `sp+0` | `sp+1` |
| `lr` в кадре | `sp+0x24` | `sp+0x1c` | `sp+0x18` |
| value→`lr` | `0x20` (32) | `0x1c` (28) | `0x17` (23) |
| `pop`-список | `r1,r2,r3,r4,r5,r6,r7,sl,fp,pc` | `r1,r2,r4,r5,r6,r7,sl,pc` | `r1,r4,r5,r6,r7,sl,pc` |
| high byte `lr` | `sp+0x27`=`0x00` | `sp+0x1f`=`0x00` | `sp+0x1b`=`0x00` |
| `r0` | `0x376e4: mov r0,#0` | fail `mvn r0,#0` / ok `mov r0,#0` | ok `mov r0,#0` / fail `mvn r0,#0` |
| request-line | 128 Б | 90 Б | 83 Б |

`[Статически]` **Симуляция кадра (независимо от прохода 1):** payload `A×filler + [48,27,23]`, записанный с `dst`, даёт в байтах `lr` ровно `48 27 23 00` → `pc = 0x00232748` (high byte — из нетронутого сохранённого `lr`). Для всех трёх примитивов — совпало.

## 3. (c) Регистры из filler — подтверждено

`[Статически]` **SMS**: из filler — `r2,r3,r4,r5,r6,r7,sl,fp` (`0x41414141`); `r1` частично (byte0 исходный, bytes1..3 занулены zero-prefill'ом на `sp+1`); `r0` легитимен; `lr` в pop-списке нет.
**RCMF**: из filler — `r1,r2,r4,r5,r6,r7,sl`; `r0` легитимен.
**RCD**: из filler — `r4,r5,r6,r7,sl`; `r1` частично (`{orig byte0, value[0..2]}`); `r0` легитимен.
`[Статически]` Для текущего каталога (`b .`) мусорные регистры не читаются; при переходе PC *после* `b .` следующие инструкции уже используют регистры/память (`ldr r6,[pc..]`, `ldr r4,[pc..]`, `str lr,[sp,#-4]!`, …) — поэтому каталог ограничен self-loop целями.

## 4. (d) High byte / forbidden / %XX — подтверждено

`[Статически]` Записи останавливаются до 4-го байта `lr` (`sp+0x27/0x1f/0x1b`) → PC = 3-байтный `.text`-адрес `0x00xxxxxx`.
Кандидаты: `0x232748` (`48 27 23`), `0x323c78` (`78 3c 32`), `0x2334d4` (`d4 34 23`), `0x2334f4` (`f4 34 23`) — все `b .`, forbidden-байтов нет; непечатные шлются `%XX` (`%3C`, `%D4`, `%F4`, `%23`). `0x226350` исключён (0x22). В `.text` 55 `b .` — все эквивалентны по безопасности («ноль регистров/ноль памяти»), «lusher»-цели лучше не существует.

## 5. (e) Длины запросов/capacity — подтверждено

`[Статически]` 128/90/83 Б ≪ лимит `0xfff−9 = 4086` Б — capacity не ограничивает ни один payload.

## 6. Критика собственного вывода

1. `[Статически]` Симуляция кадра использует модель «put bytes at dst, всё остальное = исходные значения»; порядок двух prefill-копий SMS (нули на `sp+4`/`sp+1`) учтён в тексте прохода 1, но не в симуляции (на `lr` не влияет).
2. `[Статически]` `r1`-нюанс (частично исходный байт) верен для текущих кадров; если обработчик/вызывающий передаёт в `r1` управляемый указатель — это отдельный вопрос, не влияющий на PC.
3. `[ГИПОТЕЗА]` %XX-форма рекомендательна; живой тест StartMovieStream прошёл и с raw-байтами (`27`/`23`).
4. `[Статически]` Семантика гаджетов `0x1131cc`/`0x3d5b68` взята из каталога и здесь не перепроверялась.
5. `[Проверено на камере: нет]` Ничего не отправлялось; live-подтверждение PC-контроля только цитируется из предыдущего прохода.

## 7. Воспроизведение

```sh
python3 evidence/rea-turn20-summary-x-first-pass.py    # exit 0 -> evidence/rea-turn20-summary-x-first-pass.json
python3 evidence/rea-turn20-summary-x-second-pass.py   # 27/27, 0 mismatches
arm-none-eabi-objdump -D --start-address=0x155f88 --stop-address=0x155f8c /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x1562a0 --stop-address=0x1562a4 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x156378 --stop-address=0x15637c /tmp/m1elf/text.elf
```
