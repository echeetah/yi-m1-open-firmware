# REA RCMFAdjust/RCDShootCntSet, проход 2: независимая перепроверка (objdump)

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-103`, проход 2).
Входы — только чтение: `derived/trusted/*` (SHA-256 сверены), evidence прохода 1.
Метод: **GNU `arm-none-eabi-objdump` 2.46.1** — 10 окон + пересчёт длин/байтов; Capstone только для разрешения литералов.
Камера/прибор не использовались, на камеру ничего не отправлялось.
Evidence: [`evidence/rea-rcmf-rcd-bytes-second-pass.json`](../evidence/rea-rcmf-rcd-bytes-second-pass.json), генератор [`evidence/rea-rcmf-rcd-bytes-second-pass.py`](../evidence/rea-rcmf-rcd-bytes-second-pass.py) — **16 проверок, 0 расхождений, 10 окон**.
Проход 1: [REA_RCMF_RCD_TRANSPARENCY_FIRST_PASS_RU.md](REA_RCMF_RCD_TRANSPARENCY_FIRST_PASS_RU.md), [`evidence/rea-rcmf-rcd-bytes-first-pass.json`](../evidence/rea-rcmf-rcd-bytes-first-pass.json).

---

## 1. Итог перепроверки (16/16, 0 расхождений)

| Проверка | Итог |
|---|---|
| Таблица `0x6b86ac`: `RCMFAdjust` → `0x1562a0`, `RCDShootCntSet` → `0x156378`, 45 записей | OK |
| RCMFAdjust: `push {r1,r2,r4,r5,r6,r7,sl,lr}`, `r4=0x20`/`ip=6`/`0x156c70`, prefill 6 Б через `0x163544`, ключ `Operation`, getter `0x156c0c`, memcpy `dst=sp` (`0x156308 mov r0,sp; 0x15630c bl 0x18dbb0`) с `len=end−start` | OK |
| RCMF post-memcpy: только `strcmp`-обёртки `0x29e98/0x1901dc`, затем `b 0x10158c`/`0x799ac` | OK |
| RCMF эпилоги `0x10158c`/`0x799ac`: `mvn/mov r0; pop {r1,r2,r4,r5,r6,r7,sl,pc}` | OK |
| RCDShootCntSet: `push {r1,r4,r5,r6,r7,sl,lr}`, `r4=0x1c`/`ip=3`/`0x156c70`, prefill 3 Б на `sp+1`, ключ `Cnt`, memcpy `dst=sp+1` (`0x1563ec add r0,sp,#1; 0x1563f0 bl 0x18dbb0`) с `len=end−start` | OK |
| RCD post-memcpy: `strtol 0x191a74` над `sp+1`, `str r0,[0xc1514b98]`, `b 0x124548` | OK |
| RCD эпилоги `0x124548`/`0x1134bc`: `mov/mvn r0; pop {r1,r4,r5,r6,r7,sl,pc}` | OK |
| Общий геттер `0x156c0c`: `r0=entry[+0x14]`, `r1=entry[+0x18]` (сырые offset'ы) | OK |
| Диспетчер: `URL-decode 0x14f3f8` → `strlen 0x190130` → роутер `0x15674c` | OK |
| Ключи: `"Operation"` `0x1564e4`, `"Cnt"` `0x6b840f` | OK |
| Min lengths: RCMF **31** (sp+0, lr sp+0x1c), 4-байтный 32; RCD **26** (sp+1, lr sp+0x18), 4-байтный 27 | OK |
| Request-line: 90/83 Б ≪ capacity 0xfff (лимит ≈4086) | OK |
| Target-байты: `0x226350` исключён (0x22); `0x1131cc`/`0x232748`/`0x3d5b68` годны | OK |
| Согласованность с проходом 1 | OK |

## 2. Финальные ответы

**(a) Тракт — общий.** `[Статически]` `?data=` → `0x14f3f8` (URL-decode на месте, `%XX`, `+`→0x20, NUL обрывает) → `strlen 0x190130` → токенизатор `0x1600cc` → `entries[]`; значения читаются общим геттером `0x156c0c` как `entry[+0x14]`/`entry[+0x18]` (сырые offset'ы). Отдельного парсера у RCMFAdjust/RCDShootCntSet нет (ключи ищутся `0x156a24`/`0x156aec` и `0x15699c`/`0x156aec`).

**(b) Байты.** `[Статически]` Как у ViewSize: **`0x00` — нет** (`%00` → NUL → `strlen` обрывает); **`0x22` — только 2-й байт `\"`**; **`0x5c` — только в валидном escape**; control `0x01–0x1f`, `0x7f` и `0x80–0xff` — **да** через `%XX`; `%`/`+` слать как `%25`/`%2B`.

**(c) Длины.**
* **RCMFAdjust (Operation): 31 Б** = 28 filler + 3 адресных байта (смещения 28..30); `lr` в `sp+0x1c`, старший байт `sp+0x1f` остаётся `0x00` → 3-байтный `.text`-адрес. Полная 4-байтная запись `lr` — 32 Б.
* **RCDShootCntSet (Cnt): 26 Б** = 23 filler + 3 адресных байта (смещения 23..25); `lr` в `sp+0x18`, `sp+0x1b` остаётся `0x00`. Полная запись — 27 Б.

**(d) Ёмкость.** Request-line: 90 Б (RCMF) / 83 Б (RCD); при `capacity=0xfff` лимит ≈4086 Б → обе длины проходят с большим запасом.

**(e) Ограничения/fault-safety.** `[Статически]` После memcpy у RCMF только `strcmp` против фиксированных Operation-строк (filler `"A"` → несовпадение на первом байте, без overread); у RCD только `strtol` (filler `"A"` → 0). Оба доходят до общего эпилога, который `pop`-ит перезаписанный `lr` в `PC` — путь **короче/чище**, чем у StartMovieStream. Остаточные границы: точные строки prefill не декодированы; межпроцедурная эквивалентность кадра выведена по push-спискам; live-проверок нет.

## 3. Каталог целей (предложение, НЕ тест)

| Адрес | low3 | Годен | Гаджет |
|---|---|---|---|
| `0x1131cc` | `cc 31 11` | да | `mvn r0,#0; pop {r4,r5,r6,r7,sl,pc}` — чистый выход, без записей |
| `0x232748` | `48 27 23` | да | `b .` — зависание (PC-контроль; live-confirmed на StartMovieStream) |
| `0x3d5b68` | `68 5b 3d` | да | `str r0,[r5]; pop …` — запись `r0=-1` по адресу из `r5` (у новых примитивов saved `r5` тоже управляем payload'ом) |
| `0x226350` | `50 63 22` | **нет** (0x22) | `mov r0,#0; pop …` — исключён |

`[План]` Для будущего живого теста (только с отдельным разрешением владельца): **RCDShootCntSet (`Cnt`, 26 Б)** — лучший кандидат (самая короткая длина, простейший post-memcpy); target `0x1131cc` — самый безопасный (без записей), `0x232748` — доказательство PC-контроля. StartMovieStream остаётся единственным live-confirmed.

## 4. Критика собственного вывода

1. `[Статически]` Точные prefill-строки (default Operation/Cnt) не декодированы — на длину/эффект не влияют, но fault-safety зависит от первого байта filler vs литерала.
2. `[ГИПОТЕЗА]` «strcmp мимо на первом байте» — если литерал начинается с `"A"`, несовпадение позже, но в пределах длины литерала; overread ограничен.
3. `[Статически]` Эпилоги — общие thunk'и; pop-списки сверены, эквивалентность кадра выведена по push-спискам.
4. `[Статически]` Семантика целевых гаджетов взята из `REA_HTTP_SAFE_TARGETS_*`, не перепроверялась полностью; `0x3d5b68`-вариант требует отдельного анализа RAM-целей.
5. `[Проверено на камере: нет]` Ничего не отправлялось.

## 5. Воспроизведение

```sh
python3 evidence/rea-rcmf-rcd-bytes-first-pass.py     # exit 0 -> evidence/rea-rcmf-rcd-bytes-first-pass.json
python3 evidence/rea-rcmf-rcd-bytes-second-pass.py    # 16/16, 0 mismatches
arm-none-eabi-objdump -D --start-address=0x1562a0 --stop-address=0x156378 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x156378 --stop-address=0x156460 /tmp/m1elf/text.elf
arm-none-eabi-objdump -D --start-address=0x156c0c --stop-address=0x156c18 /tmp/m1elf/text.elf
```
