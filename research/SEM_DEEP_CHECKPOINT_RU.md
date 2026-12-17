# Промежуточный checkpoint углублённой проверки семафора

17 октября 2026. Это checkpoint незавершённой цели, не финальный аудит.

Пользователь предупредил о нагрузке на компьютер. Root подтвердил два живых CBMC процесса: PID19729 (около99% CPU, RSS1103312KiB) и PID20289 (около99% CPU, RSS1566864KiB), затем завершил оба SIGTERM. Повторная проверка процессов не обнаружила CBMC/goto/java/compiler/exhaustive. Агент bounded-verification независимо подтвердил terminal sessions16757/1030 exit15 и завершённый native session66920 exit0. Partial logs сохраняются; прерванные CBMC runs не имеют вывода о корректности.

Дальнейшее ограничение: без параллельных вычислительных запусков. Следующий этап — лёгкое чтение, анализ уже полученных данных и документация. Для последующих вычислений сначала установить явные CPU/RAM/time limits и запускать не более одного процесса. Цель остаётся активной; отсутствие результата SMT не заменяется успешными native tests.

## Полученные свидетельства

- `SEM_INPUT_PROVENANCE_RU.md`: свежая цепочка originalZIP→bin→envelopes→secinfo→3decodedsections; отдельное token provenance. Отсутствуют чтения незаписанных словарных ячеек для этих потоков при выбранном cursor; hardware oracle отсутствует.
- `SEM_MODEL_CHECK_RU.md`: TLC и отдельный BFS проверили439056states/1171608transitions в16ограниченныхконфигурациях. Atomic critical sections/timer drain и абстрактный Resume требуют связи с машинными инструкциями.
- `SEM_BOUNDED_VERIFICATION_RU.md`: завершены native exhaustive actual-C tests и отрицательные контроли; CBMC остаётся незавершённым/прерванным. Последние source/bounds/results должны читаться из соответствующих manifests, а не смешиваться с ранними subsets.
- `chain-candidate6-946.json`, `trace-candidate6-946/`: шесть full-original publiccreate/start/wait→dispatch→signal/timer/delete/terminate→resume программ наARM946. Это candidate evidence, не окончательный пакет. Original routines не подменяются; suppliedCtasks и platform/MMIOmodel заданы явно.
- `SEM_TIMER_BINDING_ERRATA_RU.md`: первоначальное подозрение на ошибку прежнегоMMIOконтракта опровергнуто. Тест неправильно передал аргументы5aac со сдвигом4байта; настоящий54ec и исправленныйchain восстанавливают22810000/22810008/22810084. Wrongseed результаты сохранены отдельно и не являются vendor defect.

## Осталось до завершения цели

1. Проверить и закрепить complete original replay в обеих CPUмоделях, сопоставить его с собственной реализацией по одному набору сценариев.
2. Установить instruction-level linearization/critical sections и допустимые IRQ boundaries; проверить assumptions конечной модели.
3. Получить завершённый boundedverification результат с честными resource/bounds limits. Native exhaustive не выдавать за завершённый SMTproof.
4. Связать model traces с достижимыми concrete states, документировать различия/контрпримеры.
5. Собрать reproducible external package, requirement-by-requirement completion audit, итог доказанного/опровергнутого/неизвестного и минимальный hardware validation plan.

Никаких camera/SD/Flash/config writes не было. Полная цель не достигнута; новое состояние не меняет исторический IPC milestone manifest.
