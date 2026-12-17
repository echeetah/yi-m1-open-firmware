# Проверка предполагаемой ошибки timer MMIO: ошибка начального состояния теста

17 октября 2026. Только офлайн. Исходные ARM-инструкции исполнены в синтетической RAM/MMIO на моделях ARM946 и ARM926 одного Unicorn. Камера, конфигурация и оригинальные отчёты не изменены.

**Предположение об ошибке адресов в `IRQ_TIMER_CONTRACT.md` опровергнуто.** Настоящий initializer `0x54ec` передаёт `0x5aac` аргументы `r0=0xc14de46c, r1=0xc14de43c`. При этих аргументах timer channel0 использует `0x22810000/+8`, а demux — `0x22810084`, как указано в прежнем отчёте. Исходный контрпример передавал оба указателя на четыре байта раньше: `r0=0xc14de468, r1=0xc14de438`. Это действительно приводит к `0x22a10300/+8` и `0x22a10404`, но такое состояние не получено штатным initializer.

Автор этой проверки сначала подтвердил последствия переданных ошибочных аргументов, преждевременно приняв их соответствие `54ec`. После независимой проверки literal арифметики этот вывод отозван. Предварительное исследование сохранено для аудита: [execution.json](../evidence/sem-deep/inputs/timer-binding-errata/execution.json) и его точный [исходник](../evidence/sem-deep/inputs/timer-binding-errata/verify_wrong_seed_exploration.py). Оно не является доказательством ошибки заводского binding.

## Первоисточник и арифметика PC-relative LDR

`.text` SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`, VMA `0x2000`, взят из условной sequential software-модели. `.data` SHA-256 `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4`. В verifier эти хеши проверяются до исполнения.

Для ARM LDR значение PC при вычислении literal address равно адресу инструкции+8. Это принципиально: два соседних literal имеют разные назначения.

| Инструкция | Literal address | Raw literal | Следствие |
|---|---:|---:|---|
| `54c4: ldr r5,[pc,#0x330]` | `54c4+8+330=57fc` | `c14de438` | Demux читает enabled mask по `438`, pending-block pointer по `43c` |
| `54f0: ldr r4,[pc,#0x308]` | `54f0+8+308=5800` | `c14de43c` | Initializer начинает массив pending pointers по `43c` |
| `54f8: mov r1,r4` | — | — | `r1=c14de43c` |
| `54fc: add r5,r4,#0x30` | — | — | `r5=c14de46c` |
| `5500: mov r0,r5` | — | — | `r0=c14de46c` |
| `5504: bl 5aac` | — | — | Настоящий вызов с этими аргументами |

`5aac` сначала загружает r3 из `5af4=22810000`, r2 из `5af8=22910100`, ip из `5afc=22a10300`. `stm r0,{r3,ip}` сохраняет r3 по `[r0]`, ip по `[r0+4]`; это не последовательный layout всех literal в памяти. Далее следуют отдельные stores и изменение r3 на `+0x80`.

| Literal load instruction | Literal address | Значение |
|---:|---:|---:|
| `5aac` | `5af4` | `22810000` |
| `5ab0` | `5af8` | `22910100` |
| `5ab4` | `5afc` | `22a10300` |
| `5ac0` | `5b00` | `22b10500` |
| `5acc` | `5b04` | `22910200` |
| `5ad0` | `5b08` | `22a10400` |

Полученный штатный layout:

| RAM address | Сохранённый pointer |
|---:|---:|
| `c14de43c` | `22810080` |
| `c14de440` | `22a10400` |
| `c14de444` | `22b10600` |
| `c14de448` | `22910200` |
| `c14de46c` | `22810000` |
| `c14de470` | `22a10300` |
| `c14de474` | `22b10500` |
| `c14de478` | `22910100` |

`0xc14de438` находится **до** массива pending pointers; это software enabled mask. `55b0` использует базу RAM `c14de438`, затем `[base+0x34]=[c14de46c]=22810000`. Demux `5490` загружает `{mask,pending_pointer}` через LDM от `c14de438`; его read `[pending_pointer+4]` обращается к `22810084`.

## Исполнение и отрицательный контроль

[Текущий verifier](../evidence/sem-deep/inputs/timer-binding-errata/verify_binding.py) содержит четыре случая: два CPU × штатная подготовка/намеренно неверная подготовка. [Подтверждённый результат](../evidence/sem-deep/inputs/timer-binding-errata/final-execution.json) сохраняет source/input SHA, все PC, memory accesses, literal arithmetic и реальные аргументы на входе `5aac`.

Положительные случаи:

1. Исполнить оригинальный `5ae8(c14de47c)` для binding controller base.
2. Исполнить **полностью оригинальный `54ec`**, включая clock-preparation helpers, binding `5aac`, loop8 channel resets и callback registration. Hook только наблюдает фактические r0/r1 на входе `5aac`.
3. Исполнить оригинальный `4074`, который выполняет query, division, descriptor construction и вызов `55b0` с последующим `5770`.
4. Явно задать synthetic pending0 и исполнить оригинальный `5490` до возврата. Это позволяет проверить read address без выдуманного поведения периферии.

В обоих положительных случаях `4074→55b0` исполнил:

```text
read32  22810008 = 0
write32 22810000 = 002ee050
write32 22810084 = fffffffe
write32 22810008 = 00000001
```

Demux прочёл `22810084`. Начальное enabled mask после `54ec` было0; после настройки channel0 устанавливается bit0.

Отрицательные контроли вместо `54ec` напрямую вызывают настоящий `5aac(c14de468,c14de438)`, затем тот же `4074` и `5490`. Они воспроизводят исходный подозрительный результат: read `22a10308`, control write `22a10300`, complement write `22a10404`, start write `22a10308`, demux read `22a10404`. То есть эффект ошибочного input state реален и чувствительность проверки показана; переносить его на штатный путь нельзя.

**Ни одна factory helper функция не пропущена, не заменена и не пропатчена.** MMIO является обычной mapped RAM; проверка не утверждает аппаратные register semantics или возможность реального запуска таймера. Callback при zero-pending не вызывается. Две модели CPU одного Unicorn не считаются независимыми эмуляторами.

Воспроизведение, из корня workspace:

```sh
PYTHONPATH=/private/tmp/yi-m1-emulation-deps python3 open-firmware/evidence/sem-deep/inputs/timer-binding-errata/verify_binding.py --output /private/tmp/m1-timer-binding-independent.json
```

На текущем macOS для Unicorn JIT требуется разрешение исполнения вне restricted sandbox. Это локальное исполнение неизменённых firmware bytes, без обращения к камере или сети. Output создаётся исключительно как новый файл.

Дополнительное происхождение новых окон из оригинального ZIP сохранено в [provenance-anchors/provenance.json](../evidence/sem-deep/inputs/timer-binding-errata/provenance-anchors/provenance.json): новые anchors `54ec`, literals `57fc/5800`, config load `5618`, binding `5aac`, literal pool `5af4..5b0c`, demux load `54c4`. Для них сохранены непосредственные token file offsets и конечные literal offsets; compressed file offsets не вычисляются линейно из VMA.

## Последствие для глубокой проверки

Это конкретный пример того, зачем новая цель требует достижимости начальных состояний. Различие поведения настоящих инструкций может быть полностью вызвано неверной моделью входной RAM. Для semaphore fullchain следует использовать `54ec` либо доказанно эквивалентный seed **с аргументами `46c/43c`**, сохранив различие между enabled mask и pending pointer.

`IRQ_TIMER_CONTRACT.md`, его старый JSON и `trace_interrupts.py` не исправлялись: исследованное утверждение о выбранных MMIO адресах выдержало проверку. Нет основания объявлять заводской дефект или ошибку того отчёта. Открытым остаётся аппаратное подтверждение peripheral identity, register semantics, частоты и фактических RAM bytes после загрузки.
