# YI M1: проверяемая основа открытой прошивки

**Маркер раннего USB-guard (§15):** [229-й проход](research/USB_MODE5_MARKER_PACKET_ROUTE_TWO_HUNDRED_TWENTY_NINTH_PASS_RU.md) восстановил необходимые байты локальной parser-ветки для внутреннего key `0xa5` и direct-call цепь до worker `1113c0`. Физический вход не установлен; key меняет соседний marker `+0x1d0`, а не сохраняемый preference `+0x1cc`. Источник сохранённой единицы и реальный выбор backend 5 остаются открытыми.

**Учёт писателей сохраняемого байта (§15):** [230-й проход](research/USB_MODE5_CARRIER_MULTIPLY_LOW_BITS_TWO_HUNDRED_THIRTIETH_PASS_RU.md) исключил `39fd38` по арифметике значения: его младший byte кратен 4. В ограниченном exact A32-списке остаётся 21 адресно неразрешённый кандидат, у которого byte `1` ещё не исключён; это не полный census.

**Адресация двух других кандидатов (§15):** [231-й проход](research/USB_MODE5_INDEXED_REGISTER_STORES_TWO_HUNDRED_THIRTY_FIRST_PASS_RU.md) доказал, что на 24 прямых вызовах с индексом `0/1` записи `25df80` и `2545ac` попадают в адреса `0x302…`, а не в сохраняемый byte `c1403ab0`. Индекс ещё 14 прямых вызовов и косвенные входы не разрешены, поэтому общий консервативный счёт 21 не меняется.

**Происхождение ещё двух индексов (§15):** [232-й проход](research/USB_MODE5_STACK_INDEX_PROVENANCE_TWO_HUNDRED_THIRTY_SECOND_PASS_RU.md) проследил два вызова `254050` до стековых записей с `index=1`; на этих обычных путях store идёт в `0x302601e0`. Теперь ограничены 26 из 38 прямых A32-вызовов пары функций; 12 прямых и косвенные входы открыты, полный census и вывод о backend 5 не получены.

**Ещё два прямых индекса (§15):** [233-й проход](research/USB_MODE5_REMAINING_DIRECT_INDICES_TWO_HUNDRED_THIRTY_THIRD_PASS_RU.md) связал один вызов с `input&1`, другой — с битом 4 входного слова через стек. На показанных обычных путях ограничены 28 из 38 прямых A32-вызовов; десять прямых, косвенные входы и источник сохранённого байта остаются открытыми.

**Общий producer ещё пяти индексов (§15):** [234-й проход](research/USB_MODE5_OBJECT_INDEX_PRODUCER_TWO_HUNDRED_THIRTY_FOURTH_PASS_RU.md) нашёл запись `0/1` в поле `[object+0x16c]` при конструировании объекта, который позднее читает пять вызовов. Между записью и чтениями есть непроверенные побочные эффекты; доказанный счёт остаётся 28 из 38.

**Первый участок сохранности поля (§15):** [235-й проход](research/USB_MODE5_POST_STORE_PREFIX_TWO_HUNDRED_THIRTY_FIFTH_PASS_RU.md) исключил прямые записи и 11 синхронных вызовов от записи индекса до `2dea88` как источник изменения `[object+0x16c]` на показанном пути. Следующая граница — `2dceb4`; пять поздних индексов пока не закрыты.

**Межобъектное пересечение (§15):** [236-й проход](research/USB_MODE5_OUTPUT_ARRAY_CROSS_INDEX_TWO_HUNDRED_THIRTY_SIXTH_PASS_RU.md) доказал, что прямые записи `2dceb4` не достигают поля своего объекта, но при большом счётчике output объекта 1 может переписать индекс объекта 0. Это условный статический путь; диапазон счётчика и фактическое исполнение не подтверждены.

**Источник счётчика для этого пересечения (§15):** [237-й проход](research/USB_MODE5_COUNT_CROSS_INDEX_TWO_HUNDRED_THIRTY_SEVENTH_PASS_RU.md) выявил условный cross-index writer: output массива 0 на итерации 133 совпадает с byte счётчика массива 1. Явная инициализация счётчика 0 даёт максимум 10, поэтому одного этого маршрута недостаточно для итерации 133. Иные writers и порядок двух вызовов пока не доказаны; путь к USB backend 5 остаётся открытым.

**Копия в собственное поле (§15):** [238-й проход](research/USB_MODE5_POST_OUTPUT_COPY_ALIAS_TWO_HUNDRED_THIRTY_EIGHTH_PASS_RU.md) показал, что при возвращённом счётчике не ниже 68 конструктор копирует слово output в ранее записанное поле индекса своего объекта. Достижимость высокого счётчика не подтверждена; пять поздних вызовов по-прежнему не ограничены доказательно.

**Проверка прямых записей счётчика 1 (§15):** [239-й проход](research/USB_MODE5_COUNT1_OFFSET_CANDIDATES_TWO_HUNDRED_THIRTY_NINTH_PASS_RU.md) разобрал четыре непосредственных `STR/STRB +0x7ac` в сохранённой `.text`: ни одно не устанавливает высокий счётчик 1 на доказанном адресном пути. Вычисляемые и косвенные записи остаются открытыми; это не полный census.

**Локальные stack-callers кандидата carrier (§15):** [240-й проход](research/USB_MODE5_CARRIER_STACK_CALLERS_TWO_HUNDRED_FORTIETH_PASS_RU.md) уточнил `41b820`: post-index перед store возвращает `r4` к входному `r0`, и оба найденных прямых вызова передают локальный стек. Косвенные входы и полный writer census не закрыты; консервативные 21 и вывод о backend 5 прежние.

**Индексный MMIO-кандидат carrier (§15):** [241-й проход](research/USB_MODE5_CARRIER_INDEXED_MMIO_TWO_HUNDRED_FORTY_FIRST_PASS_RU.md) установил адреса `41dc94` при table-index `0/1`: `0x30211eec/0x30241eec`. Индексы всех трёх прямых callers не ограничены, так что это условное сужение, а не полный отрицательный вывод.

**Источники трёх индексов (§15):** [242-й проход](research/USB_MODE5_CARRIER_INDEX_ORIGINS_TWO_HUNDRED_FORTY_SECOND_PASS_RU.md) свёл один direct-маршрут к константам 0/1 с 83 промежуточными BL, а два — к byte `[input_r1+0x148]` с неизвестным диапазоном. Это задаёт точные следующие проверки, но не закрывает carrier writer.

**Один записанный byte индекса (§15):** [243-й проход](research/USB_MODE5_CARRIER_OBJECT_BYTE_ONE_TWO_HUNDRED_FORTY_THIRD_PASS_RU.md) показал прямую запись `1` в `[c146f5e0+0x148]` перед одним вызовом `3d7800` и определил две возможные цели его первого косвенного callback. Сохранность поля до позднего чтения не доказана.

**Сохранность до одного позднего чтения (§15):** [244-й проход](research/USB_MODE5_CARRIER_CALLBACK_PREFIX_TWO_HUNDRED_FORTY_FOURTH_PASS_RU.md) ограничил четыре callback сохранённой таблицы локальным стеком. При отдельном gate `1` один прямой вызов `41daec` получает index `1` и пишет в MMIO `0x30241eec`; остальные входы, источник preference и реальный backend 5 открыты.

**Вторая ветка индекса (§15):** [245-й проход](research/USB_MODE5_CARRIER_SECOND_BRANCH_CUTSET_TWO_HUNDRED_FORTY_FIFTH_PASS_RU.md) перечислил семь вызовов до чтения `[object+0x148]` на ветке gate≠1 и ограничил один короткий путь объектного helper `3e669c`. Транзитивная сохранность byte до `41daec` пока не доказана.

**Уточнение второй ветки (§15):** [246-й проход](research/USB_MODE5_CARRIER_FIRST_FIVE_CALLEES_TWO_HUNDRED_FORTY_SIXTH_PASS_RU.md) ограничил пять из шести предшествующих callee стековым выходным буфером. Остаются `423098` с 96 вложенными прямыми вызовами и полные ветки `3e669c`; поздний индекс и реальный boot→mode 5 по-прежнему открыты.

**Внутри шестого вызова (§15):** [247-й проход](research/USB_MODE5_CARRIER_SIXTH_CALLEE_PREFIX_TWO_HUNDRED_FORTY_SEVENTH_PASS_RU.md) ограничил восемь копирований локальным стеком и 83 из 88 делений ненулевыми константами. Пять вычисляемых делителей и 33 store-инструкции с промежуточными базами ещё требуют адресного доказательства; весь путь до backend 5 не замкнут.

**Guard шестого вызова (§15):** [248-й проход](research/USB_MODE5_CARRIER_SIXTH_LOOP_GUARD_TWO_HUNDRED_FORTY_EIGHTH_PASS_RU.md) доказал на обычном неалиасном цикле ненулевой делитель ещё у двух вызовов. Остались три вычисляемых делителя; предел длины цикла `N` и возможный выход индексированных stores из стека не установлены.

**Выбранный вход шестого вызова (§15):** [249-й проход](research/USB_MODE5_CARRIER_SELECTED_SIXTH_TWO_HUNDRED_FORTY_NINTH_PASS_RU.md) сверил реальные сохранённые восемь байт callback: на `355f44` функция `423098` выбирает короткую ветку без делений и пишет только в стек. Ближайший ещё неограниченный вызов перед поздним индексом — объектный `3e669c`; выводы о динамических делителях 247–248-го проходов относятся к другим входам.

**Поздний индекс выбранного входа (§15):** [250-й проход](research/USB_MODE5_CARRIER_OBJECT_HELPER_FULL_TWO_HUNDRED_FIFTIETH_PASS_RU.md) проверил все прямые и вложенные записи `3e669c`: поле объекта `c146f728` остаётся `1` при обычном стеке. Поэтому поздний `3d7970→41daec` использует index `1`, и `41dc94` пишет в `0x30241eec`, не в кандидатный carrier. Это вывод для конкретного статического входа, без камеры; первичная тень, физический носитель и boot→backend 5 не доказаны.

**Ранний условный writer тени (§15):** [251-й проход](research/USB_MODE5_PRECOPY_LATE_ONE_ALIAS_TWO_HUNDRED_FIFTY_FIRST_PASS_RU.md) нашёл после ранее исключённой записи `5650` ещё одну — `569c` пишет слово `1` по `[c14de46c]+0x58` до копии RAM-тени. Совпадение с `0x5ffe01cc` требует указателя `0x5ffe0174`; видимый инициализатор задаёт `0x22810000`, а его последующее изменение не доказано. Это условная адресная возможность, не подтверждённый источник NVRAM или USB mode 5.

**Уточнение timer-указателя (§15):** [252-й проход](research/USB_MODE5_TIMER_POINTER_REFERENCE_FAMILY_TWO_HUNDRED_FIFTY_SECOND_PASS_RU.md) ограничил все прямые A32-ссылки на его две буквальные базы и все прямые входы двух output API: показанные указатели ведут в стек или иные RAM-массивы, а инициализатор ставит `0x22810000`. Вычисляемые/косвенные writers и runtime-значение `c14de46c` остаются неизвестны.

**Окно перед копией RAM-тени (§15):** [253-й проход](research/USB_MODE5_PRECOPY_DIRECT_OUTPUTS_TWO_HUNDRED_FIFTY_THIRD_PASS_RU.md) адресно ограничил шесть из семи прямых вызовов `191b78`: их выбранные записи идут в отдельные массивы или локальный стек; три последующие global stores также не затрагивают тень. Внутри `55b0` два чтения B согласованы на одном условном состоянии, но нужное B=`0x5ffe0174` при загрузке не установлено. Физический источник `0x5ffe01cc` и реальный backend 5 не доказаны.

**Близкие литералы timer-слота (§15):** [254-й проход](research/USB_MODE5_TIMER_SLOT_NEAR_LITERAL_TWO_HUNDRED_FIFTY_FOURTH_PASS_RU.md) не нашёл прямой записи `[c14de46c]` с непосредственным смещением после 213 A32 word-загрузок близких адресов. Положительный контроль `5abc` использует вычисленный указатель и показывает предел этого отрицательного поиска. Значение B перед `55b0` и реальный выбор mode 5 неизвестны.

**Покрытие preference при условном NAND program (§15):** [255-й проход](research/USB_MODE5_CARRIER_FIRST_PROGRAM_DATA_TWO_HUNDRED_FIFTY_FIFTH_PASS_RU.md) установил: `length=0x40` на маршруте раздела 0 ведёт к первой копии `0x200` байт из RAM-тени, включая `+0x1cc`, в буфер страницы перед командой `0x80`. Успешное сохранение, обратная загрузка и вход в backend 5 пока не подтверждены.

[256-й проход](research/USB_MODE5_BOOT_READ_BOUNDARY_TWO_HUNDRED_FIFTY_SIXTH_PASS_RU.md) ограничил обратное направление: известные IPL section-loader и boot-status NAND-read не показывают заполнения тени до `f5508`; отсутствие других IPL/DMA/BootROM-путей и NVRAM-сохранность этим не доказаны.

[257-й проход](research/USB_MODE5_IPL_PLUS4_CALLBACK_TWO_HUNDRED_FIFTY_SEVENTH_PASS_RU.md) разрешил промежуточный IPL callback: для начального boot-status `1` он вызывает инициализацию NAND-контроллера, но вложенные аппаратные эффекты ещё не позволяют вывести обратную загрузку preference.

[258-й проход](research/USB_MODE5_IPL_F9_SCRATCH_TWO_HUNDRED_FIFTY_EIGHTH_PASS_RU.md) проследил условную ветку инициализации до первого IPL controller scratch `0x2300dd20` и NAND MMIO. Фактическое чтение раздела 0 в тень `0x5ffe0000` этим не показано.

[259-й проход](research/USB_MODE5_IPL_SCRATCH_COPY_TWO_HUNDRED_FIFTY_NINTH_PASS_RU.md) установил направление одной локальной копии: динамический буфер `[0x2300ee50+8]` → IPL scratch, 512 байт. Доставка этих данных в preference-тень не прослежена.

[260-й проход](research/USB_MODE5_IPL_READ_SOURCE_TWO_HUNDRED_SIXTIETH_PASS_RU.md) подтвердил локальные stores указателя в wrapper `95aa→8de4`, но **его привязка к status-1 буферу `0x2300f700` опровергнута 263-м проходом**: для этого адреса выбирается прямая ветка `9766→8b32`.

[261-й проход](research/USB_MODE5_IPL_PREDISPATCH_COPY_GATE_TWO_HUNDRED_SIXTY_FIRST_PASS_RU.md) сузил эту достижимость: прямой предобработчик команды `0x20` временно ставит sentinel `−1` и при стабильном состоянии обходит оба прямых перехода в copy `8ada`. Основной dispatch этой команды ещё не прослежен до конца; перенос в preference-тень, постоянный носитель и реальный backend 5 не доказаны.

[262-й проход](research/USB_MODE5_IPL_MAIN_READ_PIO_TWO_HUNDRED_SIXTY_SECOND_PASS_RU.md) проследил основной dispatch `0x20→7b28`: при достижении хвоста и буфере `0x2300f700` он условно читает 512 байт из регистра контроллера `0x2180101c` в IPL RAM. Ранние status-условия и дальнейший перенос в preference-тень остаются открытыми; фактический NAND-read, постоянство байта и backend 5 не подтверждены.

[263-й проход](research/USB_MODE5_IPL_F700_BRANCH_ERRATUM_TWO_HUNDRED_SIXTY_THIRD_PASS_RU.md) побайтово исправил происхождение этого чтения: status-1 callback ставит `0x2300f700` и command `0x20` прямо в `9766`, затем вызывает `8b32` на две страницы. `95aa/8de4` для такого адреса обходится. После возврата main проверяет заголовок буфера и передаёт его известному section-loader; его десять target-диапазонов не пересекают preference-тень. Результат PIO-аудита остаётся условным; иной boot-read и реальный backend 5 не доказаны.

[264-й проход](research/USB_MODE5_IPL_READ_ENTRY_CUTSET_TWO_HUNDRED_SIXTY_FOURTH_PASS_RU.md) уточнил условия PIO первой страницы: нужен bit 6 `d460`, runtime `eefa>0` и `ef00[0]≠0xffff`. Последнее значение иначе заполняет буфер `0xff` без чтения из контроллера. Успешная ветка ранней инициализации может поставить bit 6, но остальные условия и достижение PIO-хвоста на камере не измерены.

[265-й проход](research/USB_MODE5_IPL_READ_STATE_MAP_TWO_HUNDRED_SIXTY_FIFTH_PASS_RU.md) восстановил источник map-entry: initializer заполняет `ef00` значениями `0xffff`, затем успешная ветка копирует таблицу из RAM `e5e0+0xc`; при положительной длине `ef00[0]` происходит из `[e5ec]`. Условно сохраняемые sentinels `e5b8/e5b4=−1` направляют command `0x20` через прямой dispatch и начальный reset descriptor. Содержимое таблицы и аппаратный успех остаются неизвестны.

[266-й проход](research/USB_MODE5_IPL_MAP_SCRATCH_SOURCE_TWO_HUNDRED_SIXTY_SIXTH_PASS_RU.md) условно продлил origin первой записи до FIFO контроллера `0x2180101c`: успешный `5618→5316` заполняет scratch `0x2300dd20`, откуда седьмой halfword проходит через `dd2c→e5ec→ef00[0]`. Страница NAND, значение записи, перенос в preference-тень и постоянство после питания по-прежнему не доказаны.

[267-й проход](research/USB_MODE5_IPL_PAGE_SELECTION_TWO_HUNDRED_SIXTY_SEVENTH_PASS_RU.md) восстановил алгоритм выбора индекса этого чтения: после попыток `5818(0/1)` по runtime-карте `d480` выбирается первый кандидат, отсутствующий среди двух групп записей. Значение индекса зависит от контроллера и runtime-геометрии, поэтому номер NAND-страницы офлайн не установлен; источник preference-тени всё ещё отдельный вопрос.

[268-й проход](research/USB_MODE5_GOAL_DECISION_CUTSET_TWO_HUNDRED_SIXTY_EIGHTH_PASS_RU.md) сопоставил центральные доказательства §15: restore byte `1` сам не запускает backend 5, но условный event/guard-путь может использовать её без gate2; ранняя ветка guard, напротив, обнуляет byte. Это третья возможность между «автоматическая persistent-настройка» и «только gate2». Холодный источник тени, writer `1`, сохранность byte и реальное исполнение остаются неподтверждёнными.

[269-й проход](research/USB_MODE5_ROUTER_FINAL_SUFFIX_TWO_HUNDRED_SIXTY_NINTH_PASS_RU.md) проверил конец условной preference-ветки: `c1a0c` при обоих прямых вызовах получает `r0=r1=0` и только читает `c1420670`; если это слово равно нулю, после чтения preference `1` код обходит дополнительный helper и вызывает `b4cf0(5)`. Достижение этой точки с сохранённой `1` и постоянство её источника по-прежнему не доказаны.

**Продолжение §15:** [196-й проход](research/USB_MODE5_WORKER_COALESCED_BITS_HUNDRED_NINETY_SIXTH_PASS_RU.md) показал условный порядок в одном worker-цикле: обработка control-запроса `0x38` может снять головную запись FIFO до mailbox-send, если один event-снимок содержит bit 0 и bit `0x10`. Фактическое coalescing, сохранность preference и работа mode 5 на камере не подтверждены.

**Источник сохраняемой тени (§15):** [198-й проход](research/USB_MODE5_SHADOW_IPL_TRANSFER_HUNDRED_NINETY_EIGHTH_PASS_RU.md) исключил известные десять переносов секций IPL как прямой источник RAM `[0x5ffe0000,0x5ffe04a0)`. Отдельный NAND-read и BootROM не исключены; постоянная природа байта и путь к mode 5 остаются неподтверждёнными.

**Поздний guard (§15):** [199-й проход](research/USB_MODE5_LATE_GUARD_TWO_PASS_HUNDRED_NINETY_NINTH_PASS_RU.md) уточнил, что условный успешный выход требует двух проходов через guard и сохранности preference/USB-состояния после вызовов первого прохода. Это пока не доказанный путь к mode 5 на камере.

**Уточнение guard:** [200-й проход](research/USB_MODE5_FIRST_PASS_R5_TWO_HUNDREDTH_PASS_RU.md) подтвердил сохранение `r5=0` на выбранном первом проходе при нормальных возвратах. Сохранность RAM preference и USB-состояния всё ещё неизвестна.

**Следующее уточнение:** [201-й проход](research/USB_MODE5_FIRST_PASS_MANDATORY_HELPER_TWO_HUNDRED_FIRST_PASS_RU.md) установил обязательный вызов `a26dc` после нормального возврата `a2568`; внутри него есть дополнительные условные USB-проверки. Они не подтверждают достижимость mode 5 и требуют проверки побочных эффектов.

**Флаг первого guard-прохода:** [202-й проход](research/USB_MODE5_FIRST_PASS_FLAG_CLEAR_TWO_HUNDRED_SECOND_PASS_RU.md) показал, что обязательный `a26dc` обнуляет `c09b34d0` перед нормальным возвратом и при ненулевом входном флаге считывает USB-handle. Сохранность preference и вход в mode 5 всё ещё не доказаны.

**Второй guard-проход:** [203-й проход](research/USB_MODE5_SECOND_PASS_TABLE_ALIAS_TWO_HUNDRED_THIRD_PASS_RU.md) вычислил адрес одной косвенной табличной записи `a2c48→a2b98`: `c09b4860`, отдельно от gate `c09b4bbc` и preference `c1401178`. Остальные побочные эффекты и NVRAM-источник открыты.

**Status-развилка второго прохода:** [204-й проход](research/USB_MODE5_SECOND_PASS_STATUS_BRANCH_TWO_HUNDRED_FOURTH_PASS_RU.md) показал условный повтор `a295c→a26dc` при `[c1409898]=−2`; это нужно учитывать при проверке сохранности preference и USB-состояния. Runtime-status не измерен.

**Таблица второго прохода:** [205-й проход](research/USB_MODE5_SECOND_PASS_A8AA8_TABLES_TWO_HUNDRED_FIFTH_PASS_RU.md) исключил три конкретные операции `a8aa8` как записи в USB gate/preference; рассчитаны адреса `c09b4864` и `c09b4aa8`. NVRAM-источник и backend 5 остаются неподтверждёнными.

**IPL boot-read:** [206-й проход](research/USB_MODE5_IPL_CALLBACK_DESTINATION_TWO_HUNDRED_SIXTH_PASS_RU.md) показал, что условный boot-callback читает NAND в `0x2300f700`, а два других прямых вызова общей read-функции используют стековый буфер. Четвёртый получает адрес от section-loader; его известные переносы проверены в 198-м проходе. Иные ранние источники RAM-тени preference `0x5ffe0000` не исключены.

**Начальная таблица IPL:** [207-й проход](research/USB_MODE5_IPL_BOOT_STATUS_CALLBACKS_TWO_HUNDRED_SEVENTH_PASS_RU.md) установил, что из boot-status `0..3` ненулевые read/section-loader callback первоначально получает только status `1`; поздние изменения структуры и фактический status на камере неизвестны.

**Перед копией RAM-тени:** [208-й проход](research/USB_MODE5_SHADOW_PRECOPY_CALLS_TWO_HUNDRED_EIGHTH_PASS_RU.md) исключил прямые stores двух непосредственно предшествующих main-runtime функций как источник `0x5ffe0000`; их вложенные функции и ранние boot-стадии остаются открытыми.

**Второй guard:** [209-й проход](research/USB_MODE5_SECOND_PASS_32E80_DIRECT_TWO_HUNDRED_NINTH_PASS_RU.md) разрешил собственные stores обязательного `808cc` и соседнего `33c44`: они не пишут preference `c1401178`; вложенные функции ещё не исключены.

**Kernel-хвост второго guard:** [210-й проход](research/USB_MODE5_32E80_KERNEL_TAIL_TWO_HUNDRED_TENTH_PASS_RU.md) ограничил собственные табличные записи `198eec/198d64` диапазоном `c15d1e80..c15d5514` и выписал точные TCB-pointer значения, которые понадобились бы для alias с preference. Фактическое состояние TCB и вложенные эффекты неизвестны.

**Источник current TCB:** [211-й проход](research/USB_MODE5_TCB_SCHEDULED_PROVENANCE_TWO_HUNDRED_ELEVENTH_PASS_RU.md) проследил выбранные записи scheduled pointer из ready-очереди до current pointer, который использует `198eec`. Аллокатор TCB и полный census writers ещё не установлены.

**Условный флаг второго guard:** [212-й проход](research/USB_MODE5_32E80_CONDITIONAL_FLAG_TWO_HUNDRED_TWELFTH_PASS_RU.md) показал, что `8c314/8c31c` при определённых условиях очищают отдельный байт `c14c8df2`, а не preference `c1401178`. Вложенные вызовы и достижимость mode 5 остаются открытыми.

**Предикат второго guard:** [213-й проход](research/USB_MODE5_2D398_SELECTED_PREDICATE_TWO_HUNDRED_THIRTEENTH_PASS_RU.md) вывел точное условное уравнение для `2d398` при стабильном mode-byte `0`: результат зависит от `c14010a4` и `c150fb88`, а выбранный путь не пишет preference. Реальные значения этих слов и полный guard не установлены.

**Совместимость локальных вызовов guard:** [214-й проход](research/USB_MODE5_808CC_PREDICATE_WITNESS_TWO_HUNDRED_FOURTEENTH_PASS_RU.md) предъявил условное состояние, при котором `808cc` сам подготавливает оба нулевых слова для `2d398=1`. Это ещё не подтверждает сохранность preference через весь guard или mode 5 на камере.

**Хвост guard при нулевом handle:** [215-й проход](research/USB_MODE5_32E80_INVALID_HANDLE_CUTSET_TWO_HUNDRED_FIFTEENTH_PASS_RU.md) показал ранний возврат обоих kernel API до глобальных записей при `[c140e47c]=0`; caller игнорирует их ошибку. Значение handle на камере неизвестно.

**Ранние callee второго guard:** [216-й проход](research/USB_MODE5_808CC_FIRST_LAYER_TWO_HUNDRED_SIXTEENTH_PASS_RU.md) ограничил собственные stores `74244`, `80534` и `b0ddc`, но оставил открытыми 65 вложенных callsite и сохранность preference.

**Выходные указатели одного callee:** [217-й проход](research/USB_MODE5_7FE28_STACK_OUTPUTS_TWO_HUNDRED_SEVENTEENTH_PASS_RU.md) проследил четыре вызова `7fe28` до локальных стековых слотов. Остальные вложенные эффекты `808cc` и полный путь mode 5 остаются открытыми.

**Кандидаты записи RAM-носителя:** [218-й проход](research/USB_MODE5_CARRIER_STORE_TRIAGE_TWO_HUNDRED_EIGHTEENTH_PASS_RU.md) отнёс три `STR/STRB +0x1cc` к другим базам; 39 кандидатов ограниченной A32-переписи всё ещё не разрешены, а диапазонные копии и boot-источник тени вне её.

**Уточнение баз RAM-носителя:** [219-й проход](research/USB_MODE5_CARRIER_BRANCH_BASES_TWO_HUNDRED_NINETEENTH_PASS_RU.md) исключил `17ec4c` из кандидатов на `c1403ab0`: обычная ветка пишет в `c144b958`, осталось 38 кандидатов. Для `17e100` это доказано лишь на одной ветке, поэтому адрес пока не исключён.

**Две дополнительные базы:** [220-й проход](research/USB_MODE5_CARRIER_DIRECT_BASES_TWO_HUNDRED_TWENTIETH_PASS_RU.md) доказал адреса `c1454778` и `0x301001d8` для stores `1d3d28`/`241be4`. В ограниченной A32-переписи осталось 36 неразрешённых кандидатов; NVRAM-источник и реальный mode 5 неизвестны.

**Ранний вычисляемый writer:** [221-й проход](research/USB_MODE5_PRECOPY_TIMER_ALIAS_TWO_HUNDRED_TWENTY_FIRST_PASS_RU.md) довёл `191b78→55b0` до условной записи `[c14de46c]+0x50`; показанный пакет даёт слово `0xb71b0050`, поэтому этот путь не создаёт preference-byte `1` даже при alias с тенью. Указатель инициализируется значением `0x22810000`; сохранность до копии тени не доказана.

**Порядок timer binding:** [222-й проход](research/USB_MODE5_TIMER_INIT_BOOT_ORDER_TWO_HUNDRED_TWENTY_SECOND_PASS_RU.md) установил, что `54ec→5aac` предшествует приложению `dbac→191b78` на обычном boot-пути; сохранность `[c14de46c]` между ними ещё не проверена.

**Фильтр писателей единицы:** [223-й проход](research/USB_MODE5_CARRIER_VALUE_FILTER_TWO_HUNDRED_TWENTY_THIRD_PASS_RU.md) исключил значение byte `1` у 11 из 36 пока адресно неразрешённых direct A32 stores `+0x1cc`; 25 остаются не исключёнными по значению, без доказательства совпадения их баз с носителем.

**Условие и битовый сдвиг:** [224-й проход](research/USB_MODE5_CARRIER_VALUE_PREDICATES_TWO_HUNDRED_TWENTY_FOURTH_PASS_RU.md) исключил ещё две записи `+0x1cc` по значению: условный ноль и слово `(r2&63)<<2`. Итого 13 исключений по значению, 23 адресно неразрешённых кандидата без такого исключения; источник сохраняемой единицы и запуск mode 5 не доказаны.

**База через вызовы:** [225-й проход](research/USB_MODE5_CARRIER_CALLEE_PRESERVED_BASE_TWO_HUNDRED_TWENTY_FIFTH_PASS_RU.md) адресно исключил `2cd29c`: семь промежуточных вызовов не меняют `r4=c1598af0`, поэтому `STRB` идёт в `c1598cbc`, а не `c1403ab0`. Остаются 35 адресно неразрешённых точных A32 `+0x1cc` stores; 22 из них не исключены по значению.

**Ранний источник тени:** [226-й проход](research/USB_MODE5_IPL_SHADOW_HANDOFF_TWO_HUNDRED_TWENTY_SIXTH_PASS_RU.md) проверил прямой хвост IPL после загрузчика секций и широкий диапазон адресных констант `0x5ff…` в сохранённых IPL/ND1. Прямого boot-read в `0x5ffe0000` в этом хвосте не обнаружено; вычисляемые адреса, другие ранние пути и BootROM остаются возможными. Постоянный источник byte `1` не доказан.

**Второй вход mode 5:** [227-й проход](research/USB_MODE5_ROUTER_CALLBACK_ENTRY_TWO_HUNDRED_TWENTY_SEVENTH_PASS_RU.md) связал `3fd778` с отложенной очередью callback. Оба найденных отправителя дают selector `0`; при неизменённой доставке callback обнуляет `c1401178` до общего guard. Ветка selector `1` есть, но её отправитель и сохранение настройки не доказаны.

**Соседнее условие guard:** [228-й проход](research/USB_MODE5_COMPANION_MARKER_COMMAND_TWO_HUNDRED_TWENTY_EIGHTH_PASS_RU.md) нашёл внутренний key `0xa5` и setter marker `[c14038e4+0x1d0]` с условным маршрутом сохранения. Marker `0x554f4646` заставляет ранний guard обнулить runtime preference; setter не пишет искомый byte `+0x1cc`. Внешняя доступность key и источник `1` не установлены.

**Исправление §17–19, USB-идентичность:** [197-й проход](research/USB_GATE_IDENTITY_MAP_HUNDRED_NINETY_SEVENTH_PASS_RU.md) восстановил полную карту `c09b4bbc`: значения `>4` дают `PID=0x012e`/`ASDK00`, `0/1/3` — `0x0001`/`YI-M1`, `2/4` — `0x0000`/пустую строку. Прежняя сводка ошибочно утверждала, что ветка backend 4 пишет gate `5`: она пишет `0/3`, а `5` — в другое слово `c09b5214`. Живое `ASDK00` совместимо с исходной `.data[c09b4bbc]=6` или отдельным writer `6`; выполненный путь не измерен.

**Дополнение §18:** владелец сообщил воспроизводимый контраст между стартом с подключённым кабелем и подключением после старта, отсутствие смонтированного тома в `ASDK00` и отсутствие эффекта трёх сочетаний Playback/Q. В сохранённых IPL/ND1 нет готовых строк или дескрипторов этой идентичности; причина зависимости от кабеля и SCSI-поведение ещё не установлены.

**Текущий этап (§14–15, mode 5):** [182-й офлайн-проход](research/USB_MODE5_PTP_BULK_PARSER_HUNDRED_EIGHTY_SECOND_PASS_RU.md) нашёл собственный USB-приёмник mode 5 с PTP-заголовком и switch команд. [183-й](research/USB_ENDPOINT_MAP_IOCTL_HUNDRED_EIGHTY_THIRD_PASS_RU.md) оставил открытым mapping на Bulk OUT `0x01`. [184-й](research/USB_MODE5_LATE_GUARD_RETURN_HUNDRED_EIGHTY_FOURTH_PASS_RU.md) исправил отрицание позднего выхода preference guard; [186-й](research/USB_MODE5_GATE_HANDLE_SOURCE_HUNDRED_EIGHTY_SIXTH_PASS_RU.md) нашёл исходное значение bit 0 реестра; [187-й](research/USB_MODE5_CONTROLLER_STATUS_INIT_HUNDRED_EIGHTY_SEVENTH_PASS_RU.md) установил boot-источник USB-статуса и mask `2`; [188-й](research/USB_MODE5_LATE_UI_FALSE_WRITER_HUNDRED_EIGHTY_EIGHTH_PASS_RU.md) исключил один ложный прямой маршрут к setter preference; [189-й](research/USB_MODE5_SHADOW_STAGE_HUNDRED_EIGHTY_NINTH_PASS_RU.md) ограничил явные адресные ссылки на RAM-тень в IPL/ND1; [190-й](research/USB_MODE5_ENTRY_CAUSALITY_HUNDRED_NINETIETH_PASS_RU.md) отделил event/preference-вход от selector-входа; [191-й](research/USB_MODE5_SELECTOR_BIT_GATE_HUNDRED_NINETY_FIRST_PASS_RU.md) уточнил bit 0 USB handle; [192-й](research/USB_MODE5_CA04_IRQ_TRIGGER_HUNDRED_NINETY_SECOND_PASS_RU.md) независимо перепроверил уже описанный в 69-м проходе MMIO-предикат; [193-й](research/USB_MODE5_FIRST_MESSAGE_ORDER_HUNDRED_NINETY_THIRD_PASS_RU.md) установил условный порядок restore перед dispatch того же первого mailbox-сообщения. Восстановленное `1` не запускает mode 5 само по себе; аппаратный ответ, сохранность byte, источник тени, USB enumeration, спуск и вход без тача не доказаны. Сквозной статус — в [MASTER_STATUS_RU.md](research/MASTER_STATUS_RU.md).

**Следующее уточнение §15:** [194-й проход](research/USB_MODE5_FIFO_FIRST_MAILBOX_HUNDRED_NINETY_FOURTH_PASS_RU.md) показал условную совместимость FIFO bit `0x8` с первым mailbox-сообщением `01 04`: seed `01 01` может выставить bit, а отдельный pop снять seed до отправки mailbox. Фактический порядок и аппаратные входы остаются неизвестными.

**Исправление исследования:** [побайтовая проверка](research/DIALOG_1D00_GATE_ADDRESS_ERRATUM_TWENTY_SECOND_PASS_RU.md) обнаружила адресную ошибку в ранних отчётах: вход `0x186118` и финальный check читают `c15579d8`; `c15579dc` — отдельное слово подготовки геометрии, а не третий прямой gate подтверждения. Рабочая пара без тача пока не доказана.

**Новый аудит входов в подтверждение:** [полный прямой A32 census к `0x14fe54`](research/DIALOG_1D00_CONFIRM_DIRECT_ENTRIES_HUNDRED_FORTY_EIGHTH_PASS_RU.md) нашёл четыре call-site. Помимо известных BLE/GUI-маршрутов, `0x185f14` может передать `1` при `[c1433fac]=1` из условного пути выбора экрана `0x0a00`. Два BLE-пути способны записать эту единицу после выбора экрана; её сохранение до позднего вызова и исполнение на камере не доказаны.

[Следующий адресный разбор](research/DIALOG_1D00_BLE_FLAG_STACK_RETURN_HUNDRED_FORTY_NINTH_PASS_RU.md) показал, как fallback BLE может сохранить прежний экран `0x0a00` в GUI-стеке, записать флаг и при особом позднем событии вернуться к условному `0x14fe54(1)`. Источник этого события и совместное состояние камеры ещё неизвестны.

[Проверка полей этого события](research/DIALOG_1D00_EVENT3A_PAYLOAD_HUNDRED_FIFTIETH_PASS_RU.md) проследила требуемые `0x3a/0x6f` до двух слов одного GUI-сообщения при условии сохранности через обработчики. Такой producer от кнопки, HTTP или BLE пока не найден.

[Перепись сохранённых отправителей](research/DIALOG_1D00_EVENT3A_SAVED_SENDERS_HUNDRED_FIFTY_FIRST_PASS_RU.md) не нашла точный внешний код `0x3a` среди всех 15 классифицированных прямых отправок в GUI-очередь; косвенные вызовы, изменения RAM и обработчики остаются открытыми.

[Разбор callback табличного моста](research/DIALOG_1D00_GUI_BRIDGE_CALLBACK_CODE_HUNDRED_FIFTY_SECOND_PASS_RU.md) показал, что сохранённый код строки попадает в output перед вызовом callback, который получает входной пакет; нулевые результаты не проходят позднюю GUI-отправку. Скрытые alias-эффекты и runtime-изменения остаются открытыми.

[Проверка подписки `...a7`](research/DIALOG_1D00_A7_CCCD_PRESTATE_HUNDRED_FIFTY_THIRD_PASS_RU.md) показала: при доставленном CCCD=1 локальное событие `0x2305` формируется и при прежнем состоянии record 0, и при 1. Доступность этой операции до первой пары и дальнейший эффект остаются неподтверждёнными.

[Проверка регистрации BLE callback](research/DIALOG_1D00_BLE_CALLBACK_REGISTRATION_HUNDRED_FIFTY_FOURTH_PASS_RU.md) показала, что два указателя событий записываются до завершения внутренних инициализаторов. Для утверждения об успешном запуске нужны отдельные status-слова; живое состояние камеры и доступность до первой пары не установлены.

[Источник задания запуска BLE](research/DIALOG_1D00_BLE_SETUP_TRIGGER_HUNDRED_FIFTY_FIFTH_PASS_RU.md) условно связывает state-word `1` с постановкой `0x280ac→0x27adc` в очередь. Сохранённые callback-адреса и outer event `0x10020` видны статически; фактическое событие до первой пары и доставка очереди не доказаны.

[Проверка двух отложенных вызовов](research/DIALOG_1D00_BLE_DEFERRED_CALLBACKS_HUNDRED_FIFTY_SIXTH_PASS_RU.md) статически довела `0x163c00/0x163d40` через две очереди до косвенного `blx`. Ветка второго callback выбирается при outer code `0x200102` и вложенном слове `3`; реальное исполнение, доступность ATT до пары и успешное подтверждение остаются неподтверждёнными.

[Учёт потребителей BLE staging](research/DIALOG_1D00_BLE_STAGED_CALLBACK_HUNDRED_FIFTY_SEVENTH_PASS_RU.md) не нашёл прямого чтения сохранённого `0x163be8` в перечисленных путях регистрации. Это ограничение прямых ссылок, не доказательство отсутствия других вызовов. Байты property характеристик также не устанавливают разрешение ATT до первой пары.

[Проверка входного ATT-разрешения](research/DIALOG_1D00_BLE_ATT_WRITE_GATE_HUNDRED_FIFTY_EIGHTH_PASS_RU.md) показала: при успешной регистрации value `…a0` имеет бит записи, value `…a7` его не имеет, а отдельный CCCD `…a7` имеет. Реальный запрос прежде проходит сервисный фильтр по состоянию соединения и может попасть в дополнительную проверку; доступ до первой пары и обход тача не подтверждены.

[Источник сервисного фильтра](research/DIALOG_1D00_BLE_SERVICE_FLAG_SOURCE_HUNDRED_FIFTY_NINTH_PASS_RU.md) найден: код создания BLE-сервиса задаёт bit `4`, поэтому входящая запись в его атрибут требует `[connection+0xc]=2`. Значение этого байта до первого сопряжения пока неизвестно; найденное условие не подтверждает обход тача.

[Источник значения `2`](research/DIALOG_1D00_BLE_CONNECTION_MODE_SOURCE_HUNDRED_SIXTIETH_PASS_RU.md) найден в инициализаторе одного объекта соединения `c14504c8`, но входящий ATT-пакет получает указатель соединения из другого поля события. Их равенство и состояние до первой пары ещё не подтверждены.

[Мост указателя в одной BLE-ветке](research/DIALOG_1D00_BLE_ATT_EVENT_POINTER_HUNDRED_SIXTY_FIRST_PASS_RU.md) статически замкнут только до внутреннего события `0x1121`: type-2 lookup принимает `c14504c8`, затем условный отправитель переносит pointer в `[event_1121+0xc]`. Источник pointer входящего ATT write остаётся неизвестным.

[Промежуточные callback](research/DIALOG_1D00_BLE_INTERVENING_CALLBACK_HUNDRED_SIXTY_SECOND_PASS_RU.md) уточнены: оба показанных зарегистрированных обработчика события `0x1401` возвращаются без изменения режима BLE-соединения. Возможная замена callback и дальнейшие вызовы пока ограничивают вывод.

[Критическое исправление BLE-цепи](research/DIALOG_1D00_BLE_EVENT_1121_1112_SPLIT_HUNDRED_SIXTY_THIRD_PASS_RU.md): таблица `0x1da4c0` направляет `0x1121` в `0x1da5bc`, а к ATT write `0x1dab88→0x1dcf60` ведёт отдельный код `0x1112`. Прежний вывод о мосте от показанного отправителя до ATT был неверным; его аудитор и отчёты исправлены.

[Producer настоящего `0x1112`](research/DIALOG_1D00_BLE_EVENT_1112_PRODUCER_HUNDRED_SIXTY_FOURTH_PASS_RU.md) найден в обработчике opcode `0x12`: он заполняет код и pointer в контексте, а отдельный зарегистрированный callback может доставить событие в `0x1da4c0` при нужных state и mask. Точное значение pointer и доступность до пары остаются неизвестными.

**Новая граница raw→GUI:** [проверка ветки `0x6ed98→0x8d688`](research/DIALOG_1D00_RAW_MODE_CASE0_HUNDRED_FORTY_FOURTH_PASS_RU.md) показала чтение одного RAM-байта и булев результат без создания GUI-события на этом пути. Другие callee raw callback и активное состояние камеры остаются открыты.

[Дополнительный cutset `0x6eb44`](research/DIALOG_1D00_RAW_6EB44_LEAVES_HUNDRED_FORTY_FIFTH_PASS_RU.md) свёл семь его ветвей к чтениям и сравнениям.

[Разбор `0x6d160`](research/DIALOG_1D00_RAW_6D160_STORE_GUARD_HUNDRED_FORTY_SIXTH_PASS_RU.md) проверил обе его ветки: условная запись вложенного helper из этого call-site пропускается. Другие callee raw callback остаются открыты.

[Косвенный вызов `0x3bf14`](research/DIALOG_1D00_RAW_3BF14_DISPATCH_HUNDRED_FORTY_SEVENTH_PASS_RU.md) при конкретных RAM-условиях использует ту же таблицу `c1414ce4`, что и `0x3b650`, и выбирает строку `0x18→0x3f8bc`; инициализация таблицы пишет RAM, а состояние на камере неизвестно.

**Текущий офлайн-проход:** [один прямой caller пересчёта BLE-слова `C`](research/DIALOG_1D00_C_WRITER_EVENT62_HUNDRED_THIRTY_FOURTH_PASS_RU.md) требует события `0x62` и результата `0x71`; [его GUI callback принадлежит сохранённому экрану `0x1d03`](research/DIALOG_1D00_C_WRITER_SCREEN_1D03_HUNDRED_THIRTY_FIFTH_PASS_RU.md), тогда как экран пары `0x1d00` использует другой callback. [Условная запись ID `0x1d03`](research/DIALOG_1D00_1D03_STATE_SELECTION_HUNDRED_THIRTY_SIXTH_PASS_RU.md) идёт в отдельное RAM-слово; [следующий проход](research/DIALOG_1D00_1D03_DESCRIPTOR_BRIDGE_HUNDRED_THIRTY_SEVENTH_PASS_RU.md) проследил возможность передать его через событие `2` и селектор `0x1492fc` в активный GUI descriptor. Исполнение этого перехода на камере не доказано. [Перепись 27 прямых сообщений с внутренним типом `0x62`](research/DIALOG_1D00_MESSAGE62_GUI_EVENT_HUNDRED_THIRTY_EIGHTH_PASS_RU.md) показывает, что в проверенном ring consumer их внешний GUI-код начинается с `0`; это не найденный источник `GUI_event[+8]=0x62`. [Все 11 прямых входов другого GUI-отправителя `0x2547c`](research/DIALOG_1D00_GUI_SENDER_2547C_CODES_HUNDRED_THIRTY_NINTH_PASS_RU.md) также проверены: в сохранённых аргументах нет `0x62` или `0x400d0/1`. [Табличный мост `0x25efc→0x260f4`](research/DIALOG_1D00_GUI_BRIDGE_25EFC_TABLE_HUNDRED_FORTIETH_PASS_RU.md) действительно ведёт к GUI-очереди, но ни одна из 62 сохранённых строк не выдаёт код `0x62`; runtime callback и другие отправители остаются открытыми. [Полный прямой census отправок `0x126d88`](research/DIALOG_1D00_GUI_QUEUE_SENDERS_HUNDRED_FORTY_FIRST_PASS_RU.md) разделил 15 GUI call-sites и пять отправок в соседние очереди; среди видимых сохранённых первых слов GUI-очереди `0x62` пока не найден. [Прямой преобразователь `0x14df54`](research/DIALOG_1D00_GUI_TRANSFORM_62_HUNDRED_FORTY_SECOND_PASS_RU.md) переписывает только входное `0x59→0x200c0`; гипотетический вход `0x62` выбирает другую ветку. [Для входов `0x400d0/1` пять GUI-обработчиков проверены](research/DIALOG_1D00_400D0_HANDLERS_HUNDRED_FORTY_THIRD_PASS_RU.md): код сохраняется до `0x14dd5c`, а при `[c1514a18]≠0` копируется в `GUI_event[+8]`; доставка и состояние камеры остаются условными. Неизменённая подписка `...a7` с кодом `0x200102` не запускает именно этот caller. Подготовка `C` до `...a0` другими путями остаётся открытой. По raw-ветви [перепись объектов](research/DIALOG_1D00_CB49_DESCRIPTOR_GRAPH_HUNDRED_THIRTY_SECOND_PASS_RU.md) и [callback после ветви `F`](research/DIALOG_1D00_CB49_SELECTOR13_CENSUS_HUNDRED_THIRTY_THIRD_PASS_RU.md) также не образуют единого исполнения. Raw→GUI-мост и подтверждение диалога без тача **не доказаны** по [общему cutset](research/DIALOG_1D00_TOUCHLESS_CUTSET_HUNDRED_FOURTEENTH_PASS_RU.md).

**Предыдущий офлайн-проход:** [хвост raw `0xc30e/f`](research/DIALOG_1D00_RAW_C30EF_TAIL_HUNDRED_NINTH_PASS_RU.md) доведён от условного входа `0x1cfd8` до вызова конструктора внутреннего `0x10070/71` и записи raw halfword в RAM при нормальном возврате. Gate отправки читает byte `[c1422108]`: значение `1` обходит отправляющую часть; есть прямые вызовы setter с аргументом `0`. Значение при диалоге, доставка, физическая кнопка и подтверждение «Да» не установлены.

**Предыдущий офлайн-проход:** [фильтры после raw `0xc30e/f`](research/DIALOG_1D00_RAW_DISPATCH_FILTERS_HUNDRED_EIGHTH_PASS_RU.md) проверены до условного входа `0x1cfd8`: один ранний фильтр в сохранённом коде всегда пропускает, другой зависит от RAM; для `0xc30f` найдена конкретная блокирующая конфигурация активного handler. Фактическое состояние камеры, физическая кнопка и подтверждение «Да» не установлены.

**Предыдущий офлайн-проход:** [producer полных ключей `02 01 80 50/90`](research/DIALOG_1D00_RAW_50_90_REAL_PRODUCER_HUNDRED_SEVENTH_PASS_RU.md) найден в фазовом обработчике и debouncer: он условно пишет оба ключа в кольцо перед ранее восстановленным raw-маршрутом. Физический источник, фактические RAM-состояния и подтверждение на экране `0x1d00` не установлены.

**Предыдущий офлайн-проход:** [проверка заголовка `0x50/0x90`](research/DIALOG_1D00_RAW_50_90_HEADER_MISMATCH_HUNDRED_SIXTH_PASS_RU.md) исключила только одну похожую ветку: она выдаёт `01 01 80 50/90`, тогда как callback требует `02 01 80 50/90`.

**Предыдущий офлайн-проход:** [два пакетных ключа → raw `0xc30e/0xc30f`](research/DIALOG_1D00_RAW_C30EF_PACKET_SOURCE_HUNDRED_FIFTH_PASS_RU.md) подтверждены на условном программном пути через очередь и таблицу переходов; найден один предшествующий sender из кольца. Источник нужных четырёх байтов установлен в более позднем сто седьмом проходе.

**Предыдущий офлайн-проход:** [raw `0xc30f` → `0x10070` → BLE-слово `C`](research/DIALOG_1D00_RAW_10070_C_JOIN_HUNDRED_FOURTH_PASS_RU.md) связал прежде раздельные маршруты. При согласованных дополнительных условиях событие может дать `C≠1` до прямой BLE-развилки `...a0`; физическая кнопка, порядок событий и успешное подтверждение не установлены.

**Предыдущий офлайн-проход:** [код `9` внутри `0x2eed48`](research/DIALOG_1D00_RAW_STATE_NINE_HUNDRED_THIRD_PASS_RU.md) доведён до тех же аппаратных выходов, что `10/11/14`: перед ними caller фиксирует type `0` и selector `2`. Все четыре кода этого callsite локально прослежены до RAM/MMIO; ранние helper, асинхронные эффекты и мост к GUI остаются открытыми.

**Предыдущий офлайн-проход:** [ветка `0x2eed48` для кодов `10/11/14`](research/DIALOG_1D00_RAW_STATE_HIGH_CODES_HUNDRED_SECOND_PASS_RU.md) доведена до RAM-копирования и регистровых записей `0x30002048/0x30152000`; внутри этого ограниченного синхронного участка GUI-вызова нет. Более ранние helper и аппаратные последствия остаются открытыми.

**Предыдущий офлайн-проход:** [общий MMIO sink raw cleanup](research/DIALOG_1D00_RAW_CLEANUP_MMIO_SINK_HUNDRED_FIRST_PASS_RU.md) доведён до шести прямых записей в регистровый блок `0x30151000`. Это уточняет один аппаратный выход после кодов `9/10/11/14`; асинхронные эффекты и переход к GUI-событию выбора «Да» открыты.

**Предыдущий офлайн-проход:** [event-handoff из raw cleanup](research/DIALOG_1D00_RAW_CLEANUP_EVENT_HANDOFF_HUNDREDTH_PASS_RU.md) отображает входной byte в четыре малых кода `9/10/11/14` и передаёт его в отдельную машину состояний. Это не создаёт прямой `GUI_event[+8]=0x400d0/1`; вложенные эффекты остаются открытыми, подтверждение «Да» не доказано.

**Предыдущий офлайн-проход:** [нулевая ветка после `0x16ae4`](research/DIALOG_1D00_RAW_FLAG_ZERO_BRANCH_NINETY_NINTH_PASS_RU.md) уточнена: два helper читают отдельные RAM-слова, а выход из цикла возвращает значение, которое единственный найденный прямой вызывающий сразу перезаписывает. Побочные эффекты cleanup и косвенные вызовы остаются открытыми; подтверждение «Да» не доказано.

**Предыдущий офлайн-проход:** [косвенный владелец callback `0x16ae4`](research/DIALOG_1D00_RAW_FLAG_CALLBACK_OWNER_NINETY_EIGHTH_PASS_RU.md) установлен: сохранённый конфигурационный указатель при своих условиях достигает `blx 0x100a84`. Результат `0` после ожидания флага выбирает ветку проверок и возможного повтора, но не прямой вход в GUI; вложенные эффекты и активность маршрута неизвестны.

**Предыдущий офлайн-проход:** [пять прямых потребителей результата `0x0f`](research/DIALOG_1D00_RAW_FLAG_0F_CONSUMERS_NINETY_SEVENTH_PASS_RU.md) проверены: один callback превращает его в `0`, четыре возвращают `0x0f` из общей функции, а её четыре прямых вызывающих перезаписывают этот результат. Прямого перехода к известным GUI-входам здесь нет; косвенные вызовы и прежние side effects остаются открытыми.

**Предыдущий офлайн-проход:** [источник флагового handle и прямые ожидающие вызовы](research/DIALOG_1D00_RAW_FLAG_HANDLE_WAIT_NINETY_SIXTH_PASS_RU.md) проверены: `0x1f4a8` создаёт handle слотов 0/1, а пять прямых вызовов режима `0x20` используют тот же handle слота 0, куда условно ставится флаг от raw callback `0x6eccc`. Это совместимый программный канал; фактическая доставка и выход к GUI-событию выбора «Да» не доказаны.

**Предыдущий офлайн-проход:** [условный флаговый handoff после raw callback](research/DIALOG_1D00_RAW_FLAG_HANDOFF_NINETY_FIFTH_PASS_RU.md) доведён до `0x19580c(handle,0x20)`: сохранённый код может поставить bit `0x20` и обработать записи ожидания. Фактический RAM-handle и получатель не известны; связь с GUI-событием и выбором «Да» не доказана.

**Предыдущий офлайн-проход:** [непосредственный потребитель raw-статуса](research/DIALOG_1D00_RAW_STATUS_SINK_NINETY_FOURTH_PASS_RU.md) установлен: для подмаршрута `0x6eccc→0x6eb44` возврат `0` очищает halfword слота, а `2` сохраняет raw-код и условно ведёт в `0x1e7c8(8,0,slot)`. Это ещё не объект GUI-события; связь с `0x1499bc` и выбором «Да» не доказана.

**Предыдущий офлайн-проход:** [ветки 0/1 raw mode-switch и их callers](research/DIALOG_1D00_RAW_MODE_PREDICATE_NINETY_THIRD_PASS_RU.md) проверены по сохранённым A32-байтам. Короткие callee возвращают предикат; `0x6eb44` по нему выбирает дальнейший путь или статус, который возвращает raw callback. Прямых stores в проверенных локальных окнах нет, но вложенные функции и дальнейшие эффекты статуса остаются открыты.

**Предыдущий офлайн-проход:** [писатель нуля привязан к экрану ID `0`](research/DIALOG_1D00_HTTP_SHOOT_SCREEN_ZERO_NINETY_SECOND_PASS_RU.md): это callback `+0x440` его descriptor. У диалога `0x1d00` тот же слот пуст, а входной callback `+0x414` другой. Именно найденный путь смены состояния после `RCDoShooting` требует переключения экранов и неизвестного порядка; подтверждение без тача не доказано.

**Предыдущий офлайн-проход:** [пять состояний callback `0x1633d4`](research/DIALOG_1D00_HTTP_SHOOT_STATE_NINETY_FIRST_PASS_RU.md) и прямые писатели его отдельного gate проверены по байтам. Один вызов пишет `2`, другой при своём условии — `0`; порядок их исполнения на камере неизвестен. Даже открытый gate этого HTTP-маршрута сам по себе не создаёт GUI-код выбора «Да».

**Предыдущий офлайн-проход:** [транзитивная ветка `RCDoShooting`](research/DIALOG_1D00_HTTP_SHOOT_DEFERRED_NINETIETH_PASS_RU.md) статически замкнута через две очереди до косвенного вызова `0x1633d4`. Если обе очереди сработают и позднее состояние изменится, callback может отправить сообщение через общий GUI sender. Его внешний код на проверенном пути — `0`, а не код выбора «Да». Успех очередей, состояние камеры и работа пары без тача не доказаны.

**Предыдущий офлайн-проход:** [прямой cutset HTTP→писатели `A/B/C`](research/DIALOG_1D00_HTTP_ABC_CUTSET_EIGHTY_NINTH_PASS_RU.md) не нашёл вызовов десяти известных writer/candidate entry в сохранённых обработчиках и двух таблицах case. Положительные контроли подтверждают поиск; похожий адрес `0x14e6c8` читает соседний байт, а не меняет `C`. Через вложенные вызовы и очереди путь остаётся открытым.

**Предыдущий офлайн-проход:** [прямой скан оставшихся 11 HTTP-обработчиков](research/DIALOG_1D00_HTTP_REMAINDER_EIGHTY_EIGHTH_PASS_RU.md) не нашёл в их сохранённых entry-интервалах прямых переходов к девяти известным адресам подтверждения. Положительные вызовы проверены; `RCWBSet` и `RCDoFocus` пишут соседние поля другой RAM-структуры.

**Предыдущий офлайн-проход:** [полная карта 19 малых HTTP type](research/DIALOG_1D00_HTTP_LOW_TYPES_EIGHTY_SEVENTH_PASS_RU.md) связала 19 команд с отдельной таблицей case `0x6b8304`. Вместе с предыдущими проходами точный case установлен для 34 из 45 сохранённых HTTP-имён.

**Предыдущий офлайн-проход:** [проверка HTTP-зарегистрированного callback](research/DIALOG_1D00_HTTP_CALLBACK_EIGHTY_SIXTH_PASS_RU.md) показала, что он связан с фиксированным descriptor экрана `0x1d00`, но его прямой поток передаёт двухбайтное состояние через другой API.

**Предыдущий офлайн-проход:** [три дополнительные HTTP-команды](research/DIALOG_1D00_HTTP_DIRECT_STM_EIGHTY_FIFTH_PASS_RU.md) напрямую записывают `{type,pointer}` и потому не попали в прежний поиск вызовов `0x1569c0`. `RCStartRemoteCtl`/`RCStopRemoteCtl` выбирают общий case `0x13`, `RCDoShooting` — case `0x22`; условная ветка первого может зарегистрировать callback `0x185bb8` в общей RAM-записи `c1417dcc`. Всего конкретный case теперь установлен для 15 из 45 HTTP-имён.

**Предыдущий офлайн-проход:** [проверка числовых совпадений в GUI pointer census](research/DIALOG_1D00_INTERIOR_NUMERIC_EIGHTY_FOURTH_PASS_RU.md) показала, что девять `0x253cd` принадлежат одному числовому ряду в прямом и обратном порядке. Их нельзя обоснованно считать девятью независимыми callback-указателями.

**Предыдущий офлайн-проход:** [карта типизированных HTTP RC-команд](research/DIALOG_1D00_HTTP_TYPED_CASES_EIGHTY_THIRD_PASS_RU.md) связала 12 сохранённых handler с конкретными слотами внутренней таблицы. Среди их локальных case нет прямого входа в подтверждение; транзитивные вызовы и остальные команды открыты.

**Предыдущий офлайн-проход:** [маршрут к callback экрана](research/DIALOG_1D00_HTTP_ZERO_DESCRIPTOR_EIGHTY_SECOND_PASS_RU.md) показал, что код `0` от условного HTTP-маршрута либо отбрасывается RAM-gate, либо достигает descriptor `0x1d00` без прямой замены на код выбора виджета.

**Предыдущий офлайн-проход:** [внешний код HTTP-сообщения после GUI-очереди](research/DIALOG_1D00_HTTP_CODE_ZERO_EIGHTY_FIRST_PASS_RU.md) прослежен через пять прямых GUI-обработчиков: локально он остаётся `0`, а ветка диалога, ведущая к `0x14fe54(1)`, требует другой код. Это ограниченный статический вывод.

**Предыдущий офлайн-проход:** [HTTP-команда до GUI-очереди](research/DIALOG_1D00_HTTP_DIAL_GUI_QUEUE_EIGHTIETH_PASS_RU.md) проследила `RCSwitchDialMode` через внутреннюю таблицу и кольцо до общей GUI-очереди. Внешний код локально равен `0`, вложенное сообщение — `0x2329/0x63`; runtime-доставка остаётся условной.

**Предыдущий офлайн-проход:** [вложенная таблица raw-callback](research/DIALOG_1D00_RAW_MODE_SWITCH_SEVENTY_NINTH_PASS_RU.md) разрешила второй вычисляемый переход в `0x6eccc→0x6eb44`: все шесть case и default локальны, а в четырёх прослеженных цепях туда поступают лишь ключи `0/1`. Транзитивные callee и действующий callback в RAM остаются открытыми; кнопка «Да» без тача не доказана.

**Предыдущий офлайн-проход:** [трасса нижнего транспорта GUI-пакета](research/DIALOG_1D00_PACKET_TRANSPORT_SEVENTY_EIGHTH_PASS_RU.md) привязала 18-байтное координатное чтение к блоку MMIO `0x21100400`. Это уточняет один путь к `0x400d0/1`, но не доказывает его физический источник, связь с кнопкой или подтверждение диалога без тача.

**Предыдущий офлайн-проход:** [проверка выбора ветки `DIAG`](research/DIALOG_1D00_DIAG_DEFAULT_SEVENTY_SEVENTH_PASS_RU.md) установила, что сохранённый вход диспетчера `0x10bab4` выбирает default `0x10be18`, а не case с обработчиком `DIAG`. Поэтому этот обработчик пока нельзя считать доступным сервисным входом для чтения RAM.

**Ранее:** [проверка сервисных строк-кандидатов](research/DIALOG_1D00_SERVICE_STRINGS_SEVENTY_SIXTH_PASS_RU.md) показала, что найденная ссылка на `INTERNAL MEMORY DUMP!!!` питает вывод текста, а локальный обработчик `DIAG`/`FORMAT` не возвращает содержимое RAM по указанному адресу. Его транспорт и прочие возможные сервисы пока не разрешены; подтверждённого канала read-only RAM нет.

**Ранее:** [перепись внешних входов в `0x2f6b60`](research/DIALOG_1D00_SWITCH_INTERIOR_SEVENTY_FIFTH_PASS_RU.md) не обнаружила прямого перехода в середину функции, сохранённого выровненного указателя на её внутренний адрес или простого внешнего PC-relative вычисления такого адреса. Возможность косвенного входа, нужные runtime-аргументы и подтверждение пары без тача остаются открытыми.

**Новый офлайн-проход:** [семь условных вызовов setter `B`](research/DIALOG_1D00_B_SETTER_SCREEN_ROUTES_FIFTY_FIRST_PASS_RU.md) получили прямые GUI-маршруты от пяти сохранённых экранов, отличных от `0x1d00`. Все проходят через GUI-стек и общий helper; три проверяют код `0x400d6`, чей входной пакет пока не связан с доступным без тача источником. [Два прямых caller другого писателя](research/DIALOG_1D00_B_SECOND_CALLER_FIFTIETH_PASS_RU.md) также локализованы вне callback диалога. Работающая пара без тача не доказана.

**Предыдущий офлайн-проход:** [передача указателя в `a37ac`](research/DIALOG_1D00_A37AC_POINTER_ESCAPE_FORTIETH_PASS_RU.md) проверила оба входа и 14 прямых вызовов этого обработчика: прямой записи нужного байта в исходный буфер не найдено. Транзитивные алиасы и предыдущий вызов общей обёртки остаются открытыми.

**Предыдущий офлайн-проход:** [динамический caller `0xa7468`](research/DIALOG_1D00_A7468_SOURCE_THIRTY_NINTH_PASS_RU.md) на исследованной петле локально не получает байт `0x54` в нужном поле; алиасы callees и другая ветка ещё не проверены.

**Предыдущий офлайн-проход:** [две серии по четыре сообщения](research/DIALOG_1D00_F1E_SEQUENCE_THIRTY_EIGHTH_PASS_RU.md) локально дают индекс №160, но аргументы `0x0041/0x0042/0x0002/0x0001`, а не `0x8054`.

**Предыдущий офлайн-проход:** [19 входов через шаблонные helpers](research/DIALOG_1D00_TEMPLATE_HELPER_CALLERS_THIRTY_SEVENTH_PASS_RU.md) установил `[source+2]=3` или `7` непосредственно перед общей обёрткой, что исключает индекс №160 для этих локальных сообщений.

**Предыдущий офлайн-проход:** [явные источники индекса `0xa0`](research/DIALOG_1D00_A0_LITERAL_CALLERS_THIRTY_SIXTH_PASS_RU.md) проверили восемь сборок сообщения к семи вызовам общей обёртки. Они выбирают строку №160, но ни одна не передаёт `source[4…5]=80 54`. Исправленный аудит учитывает порядок байтов аргумента.

**Предыдущий офлайн-проход:** [поля источников входного пакета](research/DIALOG_1D00_STACK_CALLER_FIELDS_THIRTY_FIFTH_PASS_RU.md) исключили пять прямых стековых вызовов `0x2f5b0c` из кандидатов на запись №160: их `source[2]` равно `0x03`, `0x07` или `0x0f`. Ещё один caller достигает индекса №160, но ограничивает `source[4]≤0x7e` и не даёт аргумент `0x8054`.

**Предыдущий офлайн-проход:** [писатель входного пакета и сигнал диспетчеру](research/DIALOG_1D00_RAW_PACKET_WRITER_THIRTY_FOURTH_PASS_RU.md) замкнул программную цепь от аргумента `0x2f5b0c` до объекта `*c14616d4`, event bit 0 и индексного callback. Показанный вызов из предобработчика отправляет другую четвёрку `0d 07 00 00`.

**Предыдущий офлайн-проход:** [исправление структуры таблицы и прямой dispatcher](research/DIALOG_1D00_54_DISPATCH_JOIN_THIRTY_THIRD_PASS_RU.md) показали, что `0x85ca64→0x2f7ac0` — второй слот записи №160 общей 256-записной таблицы. При условном исходном пакете `[+2…+5]=0a 00 80 54` код `0x2f7030` вызывает `0x2f7ac0(0x8054)` через `blx`; это закрывает прежний статический разрыв вызова. Происхождение такого пакета от реальной кнопки или программного канала и результат пары на камере всё ещё неизвестны. [Предобработчик `0xa3488`](research/DIALOG_1D00_54_PREHANDLER_TABLE_THIRTY_SECOND_PASS_RU.md) для последующего `02 01 c0 54` не пишет прямо в байты пакета на исследованном пути.

**Предыдущее уточнение:** [тридцать первый проход](research/DIALOG_1D00_FIFO_54_VARIANT_THIRTY_FIRST_PASS_RU.md) нашёл условный producer `02 01 c0 54` из входа `0x2f7ac0(0x8054)`. Диспетчер может принять эту четвёрку как вариант строки `02 01 80 54` через правило `+0x40`; прежний поиск только точного ключа был недостаточен. Статический вызывающий маршрут теперь найден, но его исполнение при реальном вводе, сохранность пакета через helpers и работающая пара без тача не подтверждены.

Текущий этап: [условный writer `A=1` от `0x10090`](research/DIALOG_1D00_10090_A_WRITER_THIRTIETH_PASS_RU.md), [ограниченный census alias и очисток](research/DIALOG_1D00_STAGE_RESET_ALIASES_TWENTY_NINTH_PASS_RU.md), [длина UUID `...a7`](research/DIALOG_1D00_A7_UUID_LENGTH_TWENTY_EIGHTH_PASS_RU.md), [сквозной статус](research/MASTER_STATUS_RU.md). **[Статически, условно]** В сохранённой таблице найден вход `0x54800102→0x25a98`, который при guards строит и отправляет `0x10090` через GUI-очередь; при доставке, нулевом байте `c14c7e82`, сохранённом коде и разрешающем состоянии manager обработчик пишет `A=[c1514a28]=1`. Похожая ветвь кнопочного FIFO даёт `01 01 80 54`, а точный ключ `02 01 80 54` создаётся switch только при `(r0=0x29,r1≠0)`, которого нет у 17 прямых callers. Происхождение входа `0x8054` и доступность пути без тача неизвестны. Для входа в тело `0x14fe54(1)` дополнительно нужно `[c1433f94]=1` либо `[c1434448]=1`; отдельный условный мост от `...a7` к `[c1433f94]=1` описан в [предыдущем проходе](research/DIALOG_1D00_A7_NOTIFY_SUBTYPE_SIX_TWENTY_FIFTH_PASS_RU.md). Проверенные очистки от `c1433f54` не достигают guard; иные writers и runtime-порядок не исключены. GUI-путь через физическую кнопку требует два прямых RAM-слова `c09cd0a8/c15579d8` и подходящие события; камера недоступна, пара без тача не доказана.

Предыдущий этап: [переходы статусного слова для пересчёта `C`](research/DIALOG_1D00_C_STATUS_TRANSITIONS_TWENTIETH_PASS_RU.md). **[Статически]** Инициализирующий sentinel `[c1409898]=0xa1b2c3d4` не постоянен: подтверждены writers `−3`, условной `−2` и условной `1`. Статус `1/−2` при других проверках может привести к `C=[c09c1c5c]=1`. Порядок этих переходов в живой сессии, доступность без тача и результат пары не установлены.

Предыдущий этап: [программная доставка callback пересчёта `C`](research/DIALOG_1D00_C_CALLBACK_HANDOFF_NINETEENTH_PASS_RU.md). **[Статически, условно]** Указатель `0x14de4c` из `c140f52c` помещается в запись callback `c1417dcc`, откуда `0x5a480(0)` вызывает его через `blx`. Вызов требует byte `[c1422108]=1` и сохранности указателя. Затем callback может пересчитать `C`, но живой порядок неизвестен.

Предыдущий этап: [второй writer слова `C` в BLE-развилке](research/DIALOG_1D00_BLE_C_STATE_EIGHTEENTH_PASS_RU.md). **[Статически]** Помимо обнуления `C` по `0x14e820`, найден путь `0x14e8ac→0x265b8→0x2664c`, который записывает в то же слово вычисленное значение, включая условное `1`. Сохранённое `C=1` и известный clear не определяют живое состояние при BLE-запросе.

Предыдущий этап: [писатели слова `B` в BLE-развилке](research/DIALOG_1D00_BLE_B_STATE_SEVENTEENTH_PASS_RU.md). **[Статически]** `B=[c1514a14]` может стать `1` через `0x14bae0` и семь условных вызовов setter `0x14b850`; есть несколько путей сброса в `0`. Ненулевое `B` при доставленном `PAIRING_INIT ...a0` выбирает прямой `0x14fe54(1)` мимо GUI callback, но активное RAM-состояние и создание `B=1` без тача не подтверждены.

Предыдущий этап: [указатели внутрь GUI/очереди](research/DIALOG_1D00_INTERNAL_POINTER_WORDS_SIXTEENTH_PASS_RU.md), [перепись писателей трёх исследованных RAM-слов](research/DIALOG_1D00_GATE_WRITER_CENSUS_FIFTEENTH_PASS_RU.md), [фактчек старого заявления об одном NOP](research/DIALOG_1D00_AUTOPAIR_PATCH_FACTCHECK_RU.md). **[Статически]** В расширенном literal/alias-скане новых direct writer трёх исследованных слов не найдено: известны четыре store-PC, включая временную запись `c15579dc=1` и локальный reset. В 1 510 683 сохранённых выровненных словах `.rodata/.data` внутри семи проверенных интервалов GUI/очереди найдены только два уже известных выровненных A32 pointer: `0x1499bc` и `0x186118`. Это не закрывает межпроцедурные/runtime-алиасы и raw-кнопочный мост. Старое заявление, что один NOP гарантирует выдачу токена, не подтверждается.

Предыдущий этап: [повторная сверка wrapper/PTBL/форматов/BootROM](research/P1_REMAINDER_CROSSCHECK_RU.md), [диспетчера и GUI-стека](research/P2_DISPATCH_TO_STACK_CUTSET_RU.md), [границы носителя](research/P2_STORAGE_RETURN_CARRIER_RECHECK_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] Условный маршрут PTBL остановлен перед `0x6ccc` (NAND erase-setup); для всего wrapper первая фактическая операция неизвестна. Два слота raw API и цепь GUI-события до стека подтверждены, но код конкретной физической кнопки и активные RAM callbacks неизвестны. `0x273f0` может вернуть `1` без доставки сообщения; постоянный носитель не установлен. Аудиты прошли с ограничением ресурсов, камера не использовалась. Следующий офлайн-шаг общего бэклога — consumer пары видеорежима `{0x25,c1514b9c}` либо следующий перспективный пункт, если статическая трасса упирается в runtime-состояние.

Предыдущий этап: [потребитель таблицы видеорежимов](research/VIDEO_FORMAT_ENUM_CONSUMER_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] `RCVideoFormatSet` разбирает `Resolution` по записи `id=14` с 13 строками, сохраняет индекс в `c1514b9c` и выдаёт пару `{0x25,c1514b9c}`. Числовой `0x18e764` оказался lookup по другому входному byte; связи с фактическим переключением сенсора и кодека пока нет. 52 машинных якоря проверены с ограничением ресурсов; [проверено на камере: нет]. Следующий офлайн-шаг — потребитель выходной пары.

Предыдущий этап: [перепись других писателей OSD-регистров](research/OSD_REGISTER_WRITER_CENSUS_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] Семь точных литералов дали 14 прямых ссылок и 12 store-site кандидатов для `0x30190000/14`; отдельный маршрут сохраняет слово в RAM, очищает биты `0x77` и условно восстанавливает его. Поэтому собственная host-модель маски ещё не является дисплейным драйвером. Полнота всех писателей, фактический порядок и HDMI-эффект не доказаны; [проверено на камере: нет]. Следующий офлайн-пункт — consumer-trace видеорежимов приоритета 4.

Предыдущий этап: [статическая трасса setter OSD до MMIO](research/OSD_SETTER_BACKEND_BOUND_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] При прохождении gate `0x2152d8` достигает записей в `0x30190000/14` и конфигурационного блока `0x30002070`; дополнительные MMIO-эффекты условны. 47 байтовых якорей и цели переходов/литералов проверены читающим аудитом. Назначение регистров, видимые слои и HDMI-кадр остаются неизвестными; [проверено на камере: нет]. Следующий офлайн-шаг — перепись других writers и интеграционное ревью собственной OSD-модели.

Предыдущий этап: [собственная host-реализация OSD-маски](research/OSD_MASK_IMPLEMENTATION_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [реализовано и исполнено на host] Чистый C-модуль вычисляет только установленную selector-арифметику `0x38788`; отдельный поразрядный оракул прошёл 1 048 576 шестибитных комбинаций в каждой из `-O0/-O2/UBSan`, а freestanding ARMv5TE-объект собран без неопределённых символов. Это ещё не дисплейный драйвер: `0x2152d8`, аппаратные слои и HDMI-эффект не подключены. [проверено на камере: нет] Следующий слой — трасса setter до RAM/MMIO backend и интеграционное ревью.

Предыдущий этап: [контракт OSD-маски](research/OSD_LAYER_GATE_CONTRACT_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] `0x1165e0→0x38788` принимает селекторы 0–3; селектор 0 вычисляет маску из изменяемых `A/B/S`, а не безусловно гасит все слои. Найдены 86 прямых вызовов wrapper и девять вызовов setter `0x2152d8`, восемь из которых обходят gate. Старое обещание «100% Clean HDMI» одной правкой не доказано; hardware effect и HDMI-кадры не проверены. [исполнено на host] 55 машинных якорей и caller census прошли с ограничением ресурсов. [проверено на камере: нет] Следующий намеченный слой — host-реализация контракта и трасса setter до контроллера.

Предыдущий этап: [шесть остаточных вопросов приоритетов 1–2](research/MASTER_STATUS_RU.md). [статически] [Вложенный сервис до erase](research/P1_PREERASE_DMA_SERVICE_RU.md) разрешён до DMA-дескриптора из `.rodata`; на одной условной ветви остановка перед NAND-командой `0x60` — до `0x6ccc`, но первая фактическая erase/program всего wrapper неизвестна. [Начальное заполнение PTBL](research/PTBL_STARTUP_NAND_READ_BOUNDARY_RU.md) ведёт через NAND-controller path в `c1574840`; [другой файловый вход](research/P1_LENS_DISPATCH_BOOTROM_BOUNDARY_RU.md) — `LENS_FW.lin`, а его payload и политика BootROM не доказаны. [Таблица кнопочных callback и GUI-стек](research/INPUT_DISPATCH_STACK_BOUND_RU.md) имеют адресный контракт без подтверждённого физического моста. [Граница хранения](research/P2_STORAGE_CUTSET_REVIEW_RU.md) остаётся на косвенных backend-вызовах: flash/NVRAM-носитель и отсутствие записи во всём runtime-пути не установлены. [проверено на камере: нет] Исследование полностью офлайн, без исполнения прошивки и обращения к устройству.

Предыдущий этап: [независимое негативное ревью mailbox-адаптера](research/BUTTON_MAILBOX_NEGATIVE_REVIEW_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [исполнено на host] 262 144 комбинации входных байтов режима и 480 состояний одного шага отправителя прошли при `-O0/-O2/UBSan`; исходники совпадают с ранее собранным ARMv5TE-объектом. Это проверка своего C, не доставка через настоящий RTOS mailbox. [проверено на камере: нет] Следующий намеченный офлайн-слой — контракт дисплея/OSD, затем реализация и отдельное ревью.

Предыдущий этап: [сквозной статус шести остаточных вопросов](research/MASTER_STATUS_RU.md), [граница перед NAND erase](research/P1_PREERASE_FRONTIER_RECHECK_RU.md), [источник runtime PTBL](research/PTBL_STARTUP_NAND_READ_BOUNDARY_RU.md), [census 28 вызовов диспетчера](research/P2_DISPATCH_28_CALLSITE_CENSUS_RU.md), [GUI producers](research/P2_DISPATCH_GUI_COMPLETENESS_AUDIT_RU.md), [граница storage backend](research/P2_STORAGE_PARENT_LITERAL_FRONTIER_RU.md). [статически] Установлены условные адресные пути до NAND MMIO и GUI-стека; фактически первая NAND-операция, активный callback, связь с физической кнопкой, постоянный носитель настройки и политика BootROM остаются открытыми. Камера и прошивка не запускались.

Предыдущий этап: [открытый host-адаптер FIFO → mailbox](research/BUTTON_MAILBOX_IMPLEMENTATION_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [реализовано и исполнено на host] Внедряемые `query/send/notify` сохраняют локальный порядок vendor-кода; ошибка send возвращается явно после pop, без выдуманного повтора. `-O0/-O2/UBSan` и freestanding ARMv5TE-компоновка прошли. [проверено на камере: нет] Настоящий RTOS mailbox, физическая кнопка и GUI-доставка не подтверждены; следующий шаг реализации — независимое негативное ревью.

Предыдущий этап: [контракт FIFO → mailbox и его gates](research/BUTTON_MAILBOX_GATE_CONTRACT_RU.md) со [сквозным статусом](research/MASTER_STATUS_RU.md). [статически] Найдены условные writer `mode=1/2`, точное третье output-поле query `[descriptor+0x14]`, fallback `01 0f 00 00` и порядок pop до send; результат send локально не проверяется. [Проверено на камере: нет.] Физическая кнопка, доставка mailbox и GUI-код не подтверждены. Намеченный тогда host-адаптер реализован в текущем этапе; независимое ревью остаётся следующим шагом. Код камеры не запускался.

Предыдущий этап: [сквозной статус шести остаточных пунктов](research/MASTER_STATUS_RU.md), [косвенный вход `LENS_FW.lin`](research/P1_LENS_DISPATCH_BOOTROM_BOUNDARY_RU.md), [граница raw callback](research/P2_GUI_CALLBACK_JUMP_BOUND_RU.md) и [writer поля storage parent](research/P2_STORAGE_PARENT_GATE_WRITER_RU.md). [статически] Найден второй файловый вход, но формат `.lin` и политика BootROM неизвестны; вычисляемый raw-переход ограничен локальными блоками, но мост от кнопки к GUI не замкнут; условная запись байта по `c144f4c8` не устанавливает backend или постоянный носитель. Первая NAND erase/program операция для фактического запуска зависит от RAM и контроллера. [проверено на камере: нет] Анализ только читает локальные байты прошивки; код камеры и устройство не запускались.

Предыдущий этап: [негативное ревью фильтров и связанный host-путь](research/BUTTON_PIPELINE_REVIEW_RU.md) со [сквозным статусом](research/MASTER_STATUS_RU.md). [исполнено на host] Проверены 4096 edge- и 8000 range-состояний, 10 000 операций FIFO и восемь синтетических ключей на пути чтение→фильтр→очередь; `-O0/-O2/UBSan` и совместная ARMv5TE-компоновка прошли. Активные пороги, mailbox, GPIO/pinmux, реальный MMIO backend и GUI-мост не подтверждены; камера и её прошивка не исполнялись.

Предыдущий этап: [собственные фильтры и RAM FIFO кнопочного тракта](research/BUTTON_FILTER_FIFO_IMPLEMENTATION_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [реализовано и исполнено на host] Два фильтра принимают только успешное чтение канала, а FIFO хранит до 64 четырёхбайтных событий; проверены граничные состояния, порядок очереди и ARMv5TE-сборка. Внешние gates, mailbox, GPIO/pinmux, реальный MMIO backend и GUI-мост ещё не подключены. Камера и её прошивка не исполнялись.

Предыдущий этап: [отдельное ревью адаптера канального ввода](research/CHANNEL_INPUT_REVIEW_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [исполнено на host] Найден и исправлен случай: ошибочный `read32` менял выходную структуру через `context`, а результат не очищался. Контрпример воспроизведён до исправления и прошёл после него при `-O0/-O2`; полный перебор отсчётов и ARMv5TE-сборка повторены. На том этапе модуль ещё не был связан с фильтрами, GPIO/pinmux или GUI; камера и прошивка не исполнялись.

Предыдущий этап: [собственный ограниченный адаптер чтения каналов](research/CHANNEL_INPUT_IMPLEMENTATION_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [реализовано и исполнено на host] C-модуль принимает внедрённый `read32`, не обращается к MMIO напрямую и возвращает отдельный статус ошибки вместе с `raw16`, `packed` и `level8`. Проверены все 16 допустимых индексов и 65 536 значений отсчёта при `-O0/-O2`, отдельный объект собран для ARMv5TE. Последующее ревью исправило очистку результата при ошибке callback. Это ещё не драйвер кнопок: backend, фильтры, GPIO/pinmux и GUI-мост не реализованы; камера и прошивка не исполнялись.

Предыдущий этап: [контракт канального чтения и фильтров](research/BUTTON_MMIO_FILTER_CONTRACT_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] Для четырёх показанных каналов восстановлены режимы и адреса MMIO `0x301502c0`, gate обновления RAM, два фильтра и восьмибитное значение `(raw16>>4)&0xff`. Ошибка чтения после сдвигов превращается в `x=255`, совпадая с допустимым максимальным отсчётом; открытый adapter хранит признак ошибки отдельно. Хостовые синтетические трассы проверены, камера и прошивка не исполнялись; физические органы управления и GUI-мост пока неизвестны.

Предыдущий этап: [программные источники четырёх ключей кнопочного ввода](research/BUTTON_SIGNAL_SOURCES_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически, при gates] Константные вызовы `0x6f/0x70` после обработки каналов 9/3 дают ключи `02 01 80 06/05`; отдельный пороговый producer `0x2fa50c` после каналов 5/6 даёт `02 01 80 5d/5e`. Показанный источник измерений — канальный MMIO по базе `0x301502c0`; физические кнопки, полярность и GUI-мост не установлены. Камера недоступна, прошивка не исполнялась.

Предыдущий этап: [повторная проверка шести остаточных пунктов приоритетов 1–2](research/P1_P2_RESIDUAL_RECHECK_RU.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] На одном пути инициализации установлен начальный parent-объект хранения `c144f4c0` и gate `c144f4c8`; динамические callbacks не позволяют назвать фактический backend или постоянный носитель. Повторная сверка сохранила аппаратную границу первой NAND-операции, отсутствие доказанного второго формата основной прошивки и неизвестную политику BootROM; физическая кнопка для `0x400d0/1` не установлена. [проверено на камере: нет] Работа полностью офлайн, без исполнения прошивки.

Предшествующая трасса: [офлайн-директива](NEXT_RESEARCH_DIRECTIVE.md) и [сквозной статус](research/MASTER_STATUS_RU.md). [статически] [Трасса FIFO и mailbox](research/BUTTON_FIFO_MAILBOX_PATH_RU.md) связала 64-слотовую RAM FIFO с уплотнением за `*c14616d4` и сообщение, отправляемое через `c140e780`; входы `0x6f/0x70` в `0x2f6b60` условно дают ключи `02 01 80 06/05`. [Таблица callback](research/BUTTON_CALLBACK_TABLE_QUEUE_RU.md) направляет эти ключи в `0x25ce0`, а [контракт пакетного ввода](research/BUTTON_PACKET_CONTRACT_RU.md) продолжает условный путь до сырых кодов на входе `0x1dc18`. Позднейшая трасса установила программные источники числовых входов; GPIO-пины, конкретные кнопки и итоговые GUI-коды всё ещё не установлены. [Трасса хранения](research/ACCESSIBILITY_STORAGE_DEVICE_DISPATCH_BOUND_RU.md) дошла до косвенного backend `0x1fe318`, но постоянный носитель не установлен; [проверка raw callbacks](research/RAW_CALLBACK_GUI_BRIDGE_BOUND_RU.md) не замкнула мост физической кнопки к GUI. Камера недоступна. [PTBL/NAND-ветка](research/PTBL_PRE_BODY_ERASE_BOUNDARY_RU.md) остаётся на аппаратной границе; фактическую первую erase/program-команду по файлам выбрать нельзя. Новые результаты получены только чтением [канонических секций](derived/trusted/MANIFEST.json); прошивка не исполнялась и на устройство ничего не отправлялось.

Предыдущий этап: [глубокая проверка одной цепочки семафора/таймера](research/SEM_DEEP_VERIFICATION_RU.md), [IPC и программные таймеры](research/IPC_TIMERS_IMPLEMENTATION_RU.md). [статически] Сохранены 24 исполнения общей C-программы оригиналом и собственным ядром на двух CPU-моделях, 24 IRQ-пробы, конечная модель и проверки собственного C. Доставка IRQ/MMIO синтетическая; полный kernel boot, драйверы, приложение и аппаратная проверка ещё отсутствуют.

Состояние на 17 октября 2026: создан независимый открытый набор инструментов для чтения обновления, таблиц загрузки и проверки модели LZSS. Добавлен собственный freestanding ARM-компонент настройки стеков и подготовки RAM, сравниваемый со штатным кодом в эмуляторе. Код и документация подпадают под [MIT-лицензию проекта](LICENSE). Полная замена RTOS, драйверов и приложения камеры ещё не реализована.

Предыдущий этап: [ARM-компонент, проверка исполнением и готовность полной прошивки](research/BOOT_RECONSTRUCTION_RU.md), [startup contract](research/startup_contract.md), [RTOS bootstrap](research/rtos_bootstrap.md), [UVC factcheck](research/uvc_corrected_audit.md). Тогда прошли 43 unit/integration tests и52 RAM-only ARM replay-сценария с пропуском TCM/MPU. Их границы не следует переносить на новый полный CP15 replay.

## Что установлено

- Оригинальное обновление 3.2-int проверено по SHA-256 и побайтовому совпадению с ZIP. Все внешние LENGTH/SUM разобраны с контролем границ. SUM — сумма байтов, её совпадение не доказывает подлинность.
- В `.secinfo` **55 связанных записей**, размер таблицы `0x7a4`. Имена и следующие записи определяются указателями. Фиксированный шаг для всей таблицы неверен. Последнее слово `0x9a751065` сохранено без придуманной интерпретации.
- PTBL содержит **13 записей по 24 байта**. Исправлена ошибка шага 28 байт в предыдущем аудите с сохранением его прежних версий.
- Машинный код IPL связывает `.ROM.*` с выходными секциями и передаёт аппаратному распаковщику их точные выходные длины. MMIO-база, начальный индекс `0xfee`, порядок загрузки и адресное отображение IPL подтверждены байтами и REA/Ghidra.
- Последовательная модель LZSS согласуется с независимым C-декодером и восстанавливает структурно корректные данные в местах, где старый JS-декодер повреждает их. Аппаратная эквивалентность остаётся отдельной проверкой.

Подробный [итог проверки](research/PROGRESS_AUDIT_RU.md), [контракт IPL](research/ipl_decode_contract.md), [разбор контейнера и таблиц](research/container_sections.md), [независимые проверки декодирования](research/decoder_crosscheck.md).

Текущий офлайн-статус поиска подтверждения сопряжения без тача: [сквозной статус](research/MASTER_STATUS_RU.md), [pointer census switch-входа `0x29`](research/DIALOG_1D00_SWITCH_29_POINTER_SEVENTY_FOURTH_PASS_RU.md), [фиксированная ветка `02 01 80 20`](research/DIALOG_1D00_FIFO_54_FIXED_20_SEVENTY_THIRD_PASS_RU.md), [четыре прямых threshold-слота FIFO](research/DIALOG_1D00_FIFO_54_THRESHOLD_SLOTS_SEVENTY_SECOND_PASS_RU.md), [условный аппаратный snapshot `01 01 80 54`](research/DIALOG_1D00_FIFO_54_HW_SNAPSHOT_SEVENTY_FIRST_PASS_RU.md), [checksum ответа MMIO-команды `0x74`](research/DIALOG_1D00_MMIO_74_CHECKSUM_SEVENTIETH_PASS_RU.md), [условный MMIO/IRQ producer FIFO](research/DIALOG_1D00_MMIO_74_FIFO_SIXTY_NINTH_PASS_RU.md), [перепись прямых источников FIFO для `80/c0 54`](research/DIALOG_1D00_FIFO_54_PRODUCER_CENSUS_SIXTY_EIGHTH_PASS_RU.md), [исправление прямой ответной записи и FIFO-мост](research/DIALOG_1D00_A2D94_RESPONSE_LOOP_SIXTY_SEVENTH_PASS_RU.md), [динамический кандидат пакета `0a 00 80 54`](research/DIALOG_1D00_A2D94_DYNAMIC_54_SIXTY_SIXTH_PASS_RU.md). Доказанного полного пути без тача пока нет; камера недоступна для runtime-проверки.

## Использование

Python 3.10+; основные инструменты используют стандартную библиотеку. Независимые C-тесты требуют `cc`. `trace_ipl.py` дополнительно использует Capstone. Команды запускаются из корня репозитория:

```sh
PYTHONPATH=tools python3 -m m1fw inspect research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin

PYTHONPATH=tools python3 -m m1fw extract research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin --decoder sequential --output derived/new-extraction

PYTHONPATH=tools python3 -m m1fw roundtrip-check research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin --decoder sequential

PYTHONPATH=tools python3 -m m1fw analysis-elf research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin --decoder sequential --output /tmp/m1-analysis.elf

python3 -m unittest discover -s tests -v
```

Для ZIP поддерживается `--zip-member`: без него принимается только один однозначный `firmware.bin`. Распаковка требует явного выбора модели, создаёт новый каталог и JSON происхождения, отказывается перезаписывать существующий каталог. `--section .text`, `.rodata` или `.data` ограничивает выбор. `roundtrip-check` проверяет байты в памяти и выводит JSON.

API `m1fw.lzss.decode(source, expected_length)` всегда требует выходную длину. Результат содержит `data`, `consumed`, `literal_count`, `reference_count`, `clipped_final_token`. Последнее поле показывает пересечение выходной границы последней ссылкой; `reject_clipped=True` превращает его в ошибку. На трёх заводских секциях пересечения нет. Нулевые флаги являются данными, эвристики «все следующие байты нулевые — конец» нет.

Компрессор `m1fw.lzss.encode(source)` учитывает перекрывающиеся ссылки и переход через конец кольца. Проверка повторного сжатия доказывает соответствие программной модели. Она не проверяет загрузку устройства, заголовки перепакованного обновления или аппаратный декодер.

[270-й проход](research/USB_MODE5_LATE_GUARD_B16EC_TWO_HUNDRED_SEVENTIETH_PASS_RU.md) проверил поздний `b16ec`: при нормальных возвратах он вызывает `18360`, `18748` и две разные ветки `aa78c`, обе доходят до `109e5c`. Сам `b16ec` не пишет preference, но сохранность байта через вложенные вызовы ещё не доказана; источник и cold-boot постоянство также открыты.

[271-й проход](research/USB_MODE5_LATE_GUARD_PROPERTY_TWO_HUNDRED_SEVENTY_FIRST_PASS_RU.md) уточнил один вложенный вызов позднего guard: `a4f1c(0,0x15000003)` при инициализированном слоте выбирает descriptor-store в `c14e11b7`, не в preference `c1401178`. Инициализация нулевого слота и остальные вызовы guard ещё не закрыты.

[272-й проход](research/USB_MODE5_PROPERTY_SLOT_INIT_TWO_HUNDRED_SEVENTY_SECOND_PASS_RU.md) закрыл нулевой слот того же property-вызова: `a4364(5)` пишет локальный стек и `c14107f0`, не preference `c1401178`. Альтернативная начальная ветка `db568→f48c` только читает RAM. Это не доказывает сохранность байта через общие последующие функции позднего guard или после выключения камеры.

[273-й проход](research/USB_MODE5_18748_EARLY_RETURN_TWO_HUNDRED_SEVENTY_THIRD_PASS_RU.md) показал read-only ранний выход `18748` при текущем `[c150b2bc]=2` и нашёл прямой writer этого значения. Порядок этих событий на камере, остальные вызовы guard и постоянство preference не установлены.

[274-й проход](research/USB_MODE5_B16EC_COMMON_CUTSET_TWO_HUNDRED_SEVENTY_FOURTH_PASS_RU.md) проверил одно совместное условное состояние: `18360(0)` пишет только отдельную структуру `c140ea40`, а `18748` выходит рано; оба сохраняют preference в этом синхронном срезе. Два следующих `aa78c` и cold-boot происхождение настройки остаются неподтверждёнными.

[275-й проход](research/USB_MODE5_AA78C_IPC_GATE_TWO_HUNDRED_SEVENTY_FIFTH_PASS_RU.md) установил, что два обязательных `aa78c` при обычном task-состоянии проходят в IPC `2f5b0c`; его динамический буфер и получатель остаются границей доказательства сохранности preference. Камера не использовалась.

[276-й проход](research/USB_MODE5_AA78C_RECEIVER_TWO_HUNDRED_SEVENTY_SIXTH_PASS_RU.md) нашёл условный receiver обоих пакетов: таблица `0xd8` ведёт в `2f9474`, который для фиксированных входов меняет IPC-объект и MMIO, без прямой записи preference. Доставка, другие эффекты guard и источник сохранённого байта всё ещё не подтверждены на камере.

[277-й проход](research/USB_MODE5_AA78C_REPLY_TWO_HUNDRED_SEVENTY_SEVENTH_PASS_RU.md) условно замкнул ответный handoff: receiver сигналит `0x20`, waiter копирует ответ в локальный стек, а исходный halfword возвращается без изменения. Прямые stores этого round-trip на инициализированном объекте не затрагивают preference; runtime-доставка и cold-boot persistence не доказаны.

[278-й проход](research/USB_MODE5_FIRST_GUARD_IPC_TWO_HUNDRED_SEVENTY_EIGHTH_PASS_RU.md) установил два обработчика IPC-запросов обязательного первого прохода guard: `2f751c` и `2f7578` читают общий объект и сами не пишут preference. Их ответы управляют следующим кодом, поэтому сохранность `1` через весь guard и происхождение постоянной настройки пока не доказаны.

[279-й проход](research/USB_MODE5_CA04_PRIOR_MARKER_TWO_HUNDRED_SEVENTY_NINTH_PASS_RU.md) восстановил причинный порядок ещё одного условия guard: текущий event `0xca04` записывает marker `c14e11ca=1` лишь после возврата `b1c28`, поэтому его собственный guard читает прежнее значение. Для короткого условного пути нужен предшествующий источник единицы; persistent USB mode 5 не подтверждён.

[280-й проход](research/USB_MODE5_ZERO_MARKER_GUARD_TWO_HUNDRED_EIGHTIETH_PASS_RU.md) уточнил нулевой marker: guard выполняет шесть дополнительных вызовов и затем снова приходит к общему пути. Их эффекты ещё не ограничены, поэтому нуль нельзя объявлять запретом mode 5 или доказательством сохранности настройки.

[281-й проход](research/USB_MODE5_ZERO_MARKER_38858_TWO_HUNDRED_EIGHTY_FIRST_PASS_RU.md) проследил первый из шести дополнительных вызовов при нулевом marker: `38858(1)` имеет ранний выход либо условный путь к MMIO `0x30190000`. Показанные прямые записи не меняют preference `c1401178`, но вложенные и аппаратные эффекты не замкнуты; persistence и фактический backend 5 остаются открытыми.

[282-й проход](research/USB_MODE5_ZERO_MARKER_4BCB4_TWO_HUNDRED_EIGHTY_SECOND_PASS_RU.md) ограничил прямые записи второго дополнительного вызова `4bcb4(1)`: при сохранённых регистрах они затрагивают три байта `c150c9ec` и рядом, не preference. В достижимом графе 154 callsite с ещё не закрытыми эффектами; это не подтверждает сохранность настройки или backend 5.

[283-й проход](research/USB_MODE5_ZERO_MARKER_46D28_TWO_HUNDRED_EIGHTY_THIRD_PASS_RU.md) разобрал третий дополнительный вызов при нулевом marker: `46d28(7)` обнуляет два байта, а при `[c150b268]≠1` через 23-ключевую таблицу выбирает ветку, вновь пишущую `1` в один из них. Вложенные эффекты и итоговое состояние preference ещё не доказаны.

[284-й проход](research/USB_MODE5_ZERO_MARKER_116504_TWO_HUNDRED_EIGHTY_FOURTH_PASS_RU.md) установил условие четвёртого вызова: `116504` либо возвращается по bit 25, либо вызывает два сервиса с runtime-handle; wrapper в обоих случаях возвращает `0`. Побочные эффекты сервисов на сохраняемую настройку ещё не ограничены.

[285-й проход](research/USB_MODE5_ZERO_MARKER_4BCB4_ZERO_TWO_HUNDRED_EIGHTY_FIFTH_PASS_RU.md) выяснил, что пятый вызов `4bcb4(0)` быстро возвращается лишь при входном счётчике, отличном от `1`; при `1` начинается ещё не ограниченная длинная ветка. Простое взаимное погашение пары `4bcb4(1)/4bcb4(0)` не доказано.

[286-й проход](research/USB_MODE5_ZERO_MARKER_46D28_FIVE_TWO_HUNDRED_EIGHTY_SIXTH_PASS_RU.md) завершил первый слой шести дополнительных вызовов нулевого marker: `46d28(5)` при выборе case временно пишет `0`, затем `1` в служебный byte и после двух вложенных вызовов восстанавливает прежнее значение при нормальном возврате. Вложенные эффекты, cold-boot persistence и backend 5 остаются открыты.

[287-й проход](research/USB_MODE5_ZERO_MARKER_4BCB4_SLOW_TWO_HUNDRED_EIGHTY_SEVENTH_PASS_RU.md) ограничил прямой граф длинной ветки `4bcb4(0)`: она записывает `0/1` в служебный byte `c157169a`, но содержит 94 возможных вложенных вызова с ещё не проверенными эффектами.

[288-й проход](research/USB_MODE5_ZERO_MARKER_TWO_SELECTORS_TWO_HUNDRED_EIGHTY_EIGHTH_PASS_RU.md) показал, как шестой callee дважды использует соседний временный byte `c157169b`: выбираются разные поля пакета. Их дальнейший аппаратный путь уточнён [289-м проходом](research/USB_MODE5_ZERO_MARKER_211DB4_MMIO_TWO_HUNDRED_EIGHTY_NINTH_PASS_RU.md): при успешном handle-вызове и validation выбранное слово может попасть в MMIO `0x30041010`. Сохранность preference и реальный backend 5 не подтверждены.

[290-й проход](research/USB_MODE5_ZERO_MARKER_FD960_FALLBACK_TWO_HUNDRED_NINETIETH_PASS_RU.md) нашёл два условных fallback-слова этих пакетов (`0x00d68400/0x0115cc00`): они проходят первый адресный предел контроллера, если runtime-слоты пусты. Остальные проверки и фактическое аппаратное действие остаются открытыми.

[291-й проход](research/USB_MODE5_BOOT_SHADOW_CONSTRUCTORS_TWO_HUNDRED_NINETY_FIRST_PASS_RU.md) усилил границу поиска источника тени: точных байтов адреса `0x5ffe0000/0x5ffe01cc` нет во всём сохранённом IPL/ND1 даже невыровненно; простого `MOVT`-конструктора в проверенных кодовых окнах IPL тоже нет. Вычисленный адрес, DMA и BootROM остаются возможными, поэтому cold-boot persistence всё ещё не доказано.

## Происхождение и ограничения

Входное обновление: 11 704 832 байта, SHA-256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`.

Локальные доказательства находятся в `evidence/`: JSON с хешами, фактические REA Evidence, снимок анализа, дизассемблирование и результаты тестов. `evidence/` и `derived/` исключены из Git: там есть производные проприетарного образа. В открытый исходный релиз входят наши инструменты, тестовые синтетические векторы и документация. Factory-тесты пропускаются, если локального оригинала нет.

Для REA использован `rea-agents 6.5.0`, MCP-клиент Codex и Ghidra 12.1.2. Raw import задаёт общий little-endian ARM-язык; выбор Ghidra `ARM:LE:32:v7` не устанавливает реальную модель процессора. Вырезанный IPL импортирован с отображением raw `0x4000` → VMA `0x23000000`. Истинная точка входа основного IPL — `0x23000408`; параметр REA `entry_point=0x23000000` одновременно задаёт базу и искусственную начальную функцию. Разбираемые адреса функций подтверждены отдельно. Статический анализ не исполняет MMIO и не моделирует работу NAND.

Аппаратный эталон распаковки либо документированный эквивалент движка остаётся необходим для подтверждения эквивалентности устройства. Офлайн продолжается реализация ядра по явно выбранной и перекрёстно проверенной программной модели: IRQ return, lifecycle задач, allocator, IPC и драйверные контракты. План аппаратной проверки описан в отчёте IPL; выполнение на камере требует отдельной согласованной процедуры восстановления.
