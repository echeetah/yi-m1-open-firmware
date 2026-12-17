# REA RC handlers crosscheck, проход 2: перепроверка геометрии, достижимость и финальный вердикт

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-98`), проход 2.
Входы — только чтение `derived/trusted/text.decompressed` (SHA-256 сверен).
Evidence: [`evidence/rea-rc-handlers-x-second-pass.json`](../evidence/rea-rc-handlers-x-second-pass.json), генератор [`evidence/rea-rc-handlers-x-second-pass.py`](../evidence/rea-rc-handlers-x-second-pass.py) — **7 проверок, 0 расхождений, exit 0**. Проход 1: [REA_RC_HANDLERS_GETFILE_DELETE_CROSSCHECK_FIRST_PASS_RU.md](REA_RC_HANDLERS_GETFILE_DELETE_CROSSCHECK_FIRST_PASS_RU.md).

---

## 0. Итог

`[Статически]` Геометрия перепроверена: **stride слота Delete-массива = `0x38`**, а не `0x18` (`0x15534c: rsb r3,sl,sl,lsl#3`; `0x155350: add r0,r0,r3,lsl#3` → `56*i`; в DeleteMLFile — `0x155474/0x155478`). 30 слотов × `0x38` = `0x690` заканчиваются ровно на **`ctx+0x6e4` = `0xc15158e4`** — таблице файлов (literal users `0x15187c/0x152f40/0x154a94`), что подтверждает раскладку: `ctx+0x54` массив → `ctx+0x6e4` таблица → `ctx+0xee4` флаги → `ctx+0xef0` UploadML-буфер → `ctx+0xf00` 404-флаг.

`[Статически]` Данные слота — 52 Б (`0x38−4`); строка длиннее 52 Б переполняет следующий слот; длина **≥1677 Б** от `ctx+0x58` достигает таблицы файлов (при request-line capacity ~4095 это возможно).

`[Статически]` Кадры: GetFile `push 8 regs` (saved `lr` @ `sp+0x1c`), DeleteFile `push 7 regs` (`lr` @ `sp+0x18`), DeleteMLFile то же; **никто из них не пишет в стек** — saved `lr` не перезаписывается. StartMovieStream `push 10 regs` (`lr` @ `sp+0x24`) пишет по `sp+4`/`sp+1` и перезаписывает `lr` — PC-контроль (live: зависание HTTP с power cycle).

**Финальный вердикт: StartMovieStream > DeleteFile/DeleteMLFile > GetFile.** Delete — путь порчи глобальных ctx-структур (слоты + таблица файлов) без saved-lr; downstream-эффект порчи таблицы не доказан (bounded-negative). GetFile — только data-ячейки, без управляемого memory-эффекта.

## 1. Перепроверки

| проверка | результат |
|---|---|
| stride `0x38` | `0x15534c/0x155350`, `0x155474/0x155478` — 56·i |
| конец массива | `ctx+0x54+0x690 = ctx+0x6e4` = `0xc15158e4` (file table) |
| ёмкость слота | 52 Б; len 53 → следующий заголовок; len ≥1677 → file table |
| GetFile first field | `c1514b0c` = `+0x34`; len 53 / 56 |
| saved lr | StartMovieStream — да; GetFile/Delete — нет |
| потребители | слоты/таблица файлов не доследованы — граница |

## 2. Критика

1. `[Статически]` Таблица файлов и слоты: layout записей (заголовок/данные) и потребители не полностью прослежены; порча достижима, эффект — `[ГИПОТЕЗА]`.
2. `[Статически]` Достижимость 1677+ Б `file_list` зависит от runtime capacity request-line (default `0xfff` статически найден; live не измерен).
3. `[Статически]` Saved-lr отсутствие в GetFile/Delete подтверждено отсутствием записей в стек в окнах; косвенные вызовы не исключены.
4. `[Проверено на камере: нет]` Ничего не отправлялось.

## 3. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-rc-handlers-x-second-pass.py   # 7 checks, 0 fails, exit 0
python3 evidence/rea-rc-handlers-x-first-pass.py    # 9 checks, 0 fails
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
