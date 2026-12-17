# REA RCMFAdjust / RCDShootCntSet crosscheck, проход 2: fault-safety, прозрачность, рейтинг

Дата: 2026-10-25, Europe/Belgrade. Роль: второй независимый исследователь (`task-106`), проход 2.
Входы — только чтение `derived/trusted/{text,rodata}.decompressed` (SHA-256 сверены).
Evidence: [`evidence/rea-rcmf-rcd-caller-x-second-pass.json`](../evidence/rea-rcmf-rcd-caller-x-second-pass.json), генератор [`evidence/rea-rcmf-rcd-caller-x-second-pass.py`](../evidence/rea-rcmf-rcd-caller-x-second-pass.py) — **5 проверок, 0 расхождений, exit 0**. Проход 1: [REA_RCMF_RCD_CALLER_CROSSCHECK_FIRST_PASS_RU.md](REA_RCMF_RCD_CALLER_CROSSCHECK_FIRST_PASS_RU.md).

---

## 0. Итог

`[Статически]` Перепроверено: **RCMFAdjust min 31 Б** (`dest sp+0`, `lr sp+0x1c`, pop `0x799b0`), **RCDShootCntSet min 26 Б** (`dest sp+1`, `lr sp+0x18`, pop `0x12454c`). Оба эпилога (`pop {...,pc}`) берут `pc` из перезаписанного `lr`.

`[Статически]` **Fault-safety:** между `memcpy` и `pop` нет канарейки/проверки; вызовы после копии (`0x1900c0/0x29e98/0x1901dc` у RCMFAdjust; `0x191a74` у RCDShootCntSet) сохраняют/восстанавливают свой `lr`, а `pop pc` берёт значение из кадра. ⇒ перезаписанный адрес возврата достигает `pc` (аналогично StartMovieStream).

`[Статически]` **Прозрачность:** оба обработчика получают JSON-базу из общего роутера/парсера (`0x156c70: r5=r2`), значение — декодированная JSON-строка, тот же класс, что `StartMovieStream` (`ViewSize`/`FrameRate`). Отдельного нового тракта в этих обработчиках не найдено; точная по-командная прозрачность — граница (не пере-выводилась).

`[Статически]` **Рейтинг:** RCDShootCntSet (`26 Б`) короче RCMFAdjust (`31 Б`) короче StartMovieStream (`35 Б`); но только StartMovieStream имеет **live-подтверждение** (зависание HTTP с power cycle). Для возможного будущего теста: RCDShootCntSet — минимальная длина/наименьший сопутствующий мусор, RCMFAdjust — промежуточный, StartMovieStream — максимально доказанный.

## 1. Проверки

| проверка | результат |
|---|---|
| min len | 31 / 26 — из кадров и `lr` offset |
| epilogues | `0x799b0`, `0x12454c` — `pop {...,pc}` |
| fault-safety | нет canary; helper'ы не портят `pc` до pop |
| прозрачность | тот же JSON-базовый путь (`r5=r2`) |
| границы | runtime capacity; live не выполнялось |

## 2. Критика

1. `[Статически]` Детальная цепочка `url_decode 0x14f3f8 → токенизатор 0x1600cc` для этих двух команд не пере-разбиралась; вывод «тот же класс» — по общему роутеру/JSON-базе.
2. `[Статически]` Runtime capacity request-line не измерен; достижимость 26/31 Б через GET — из статического default.
3. `[ГИПОТЕЗА]` Возможные отличия парсера для этих ключей (например, дополнительные проверки) не исключены полностью.
4. `[Проверено на камере: нет]` Новых live-тестов не было; на камеру ничего не отправлялось.

## 3. Воспроизведение

```sh
cd open-firmware
python3 evidence/rea-rcmf-rcd-caller-x-second-pass.py   # 5 checks, 0 fails, exit 0
python3 evidence/rea-rcmf-rcd-caller-x-first-pass.py    # 6 checks, 0 fails
```
`derived/trusted/*` не изменялись; патчи не применялись; камера/прибор не использовались.
