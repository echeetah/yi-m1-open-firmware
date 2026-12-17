# Контракт жизненного цикла задач YI M1

Дата: 17 октября 2026. Offline static audit; camera и MCP REA не использовались, firmware source не изменялся. Цель — конкретная основа для следующего собственного lifecycle component, а не объявление готового RTOS.

## Первичные входы и воспроизведение

```sh
python3 open-firmware/evidence/task-lifecycle/reproduce.py
```

Источник `derived/factory-sequential/text.decompressed`: 4 445 304 bytes, SHA-256 `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`. Модель `sequential-zero-ring-v1`, hardware equivalence остаётся unverified. VMA `.text` ниже соответствует decoded offset `VMA−0x2000`.

`evidence/task-lifecycle/disassembly.txt` и `instructions.json`: 627 выбранных инструкций с bytes/offsets/PC-relative literals. `contract.json`: 55 raw opcode anchors, TCB map, globals, upstream source SHA и границы. `model_cases.json`: 256 creation combinations, 72 state/ownership transitions, 36 ID/context combinations. Эти модели математические; firmware execution и emulator proof здесь **не заявляются**. Скрипт проверяет SHA и anchors до записи результатов. Inline literal pools явно исключены из executable ranges, в частности32FC–3314 и33A8–33B0.

## Функции и graph зависимостей

| Назначение по наблюдаемому поведению | VMA / decoded offset | Прямые зависимости |
|---|---:|---|
| Create | `2EAC` / `0EAC` | allocate4478, critical5384/5394, dormant3940, free4514 при rollback, optional normal dispatch4E18 |
| Internal delete | `3008` / `1008` | free4514 только kernel-owned stack; append free TCB; state0 |
| Delete nonself | `3048` / `1048` | state check;3008; optional normal dispatch |
| Start nonself | `312C` / `112C` | frame arguments; ready insertion39B0; optional normal dispatch |
| Internal terminate cleanup | `3224` / `1224` | ready deletion3A14 либо wait/timer detach + release hook; tail-call4700 mutex release |
| Self exit | `32A0`, continuation3318 | cleanup3224→dormant3940→force first-dispatch4DF4 |
| Self exit + delete | `3350`, continuation33B4 | cleanup3224→delete3008→force first-dispatch4DF4 |
| Terminate nonself | `33E0` / `13E0` | alive/lock checks;3224→3940; optional normal dispatch |

Имена сопоставлены по поведению с micro T-Kernel family, не извлечены как vendor symbols. `0x3340..334C` и `0x33DC` — epilogues после non-returning jump, не обещанный нормальный возврат self-exit.

## Vendor TCB и ID

Pool содержит 500 TCB (actual memory range `[C15BC324,C15CA5B4)`) со stride `0x74`. API использует ID1..500. Lookup literal `0x3314`, file+`0x1314`, bytes `b0c25bc1` =`C15BC2B0`, затем `MLA ptr,id,0x74,base`: **ptr=`C15BC2B0 + id*0x74`**. Поэтому first actual TCB ID1 —`C15BC324`, согласованный с initialization literal3CEC (`24c35bc1`). Это смещённая lookup base, не указатель на first TCB при id0.

| Offset | Поле / степень установления |
|---:|---|
| `00/04` | queue next/previous: ready, wait или free queue в зависимости от state |
| `08` | task ID |
| `0C` | exinf |
| `10` | stored attributes; RNG bits0x300 сняты creator |
| `14` | raw entry pointer с Thumb bit0 |
| `18` | выделенный/предоставленный stack size после observed alignment |
| `1C` | signed8 initial sysmode=1 |
| `1E` | signed16 current sysmode, при dormant восстанавливается из+1C |
| `20/21/22` | initial/base/current priority, zero-based0..31 |
| `23` | internal state byte:0 nonexistent,1 ready/run,2 wait,4 suspend,6 wait+suspend,8 dormant |
| `24` | flags bit0=klockwait и bit1=klocked по source-family match |
| `28/2C` | wait-spec pointer / wait object ID |
| `30/34/38` | wakeup count / suspend count / wait-error pointer; dormant обнуляет три слова |
| `3C..4B` | 16-byte wait-info variant region; полный union всех объектов здесь не восстановлен |
| `4C..63` | embedded timer event24bytes: links4C/50,time64@54/58,callback5C,arg60 |
| `64` | rendezvous number; initialization пишет task ID, dormant это поле не сбрасывает |
| `68` | held-mutex list pointer; dormant сбрасывает после cleanup |
| `6C/70` | initial stack top / saved frame pointer |

Прямые stores/loads lifecycle подтверждают основные offsets; интерпретации имён wait-info, flags и mutex list дополнены первичными upstream source. Timer layout согласован с отдельным timer audit. TCB layout не переносится буквально из текущего μT-Kernel3, у которого CTXB расположен раньше.

Связанные globals: free queue=`C15BC204`; current=`C15BC210`; next=`C15BC200`; ready structure=`C15BC214`; software dispatch-disabled=`C15BC20C`; independent nesting=`C14DE434`.

## Create: порядок проверок, ресурсов и rollback

Packet layout: exinf+0,attributes+4,entry+8,priority+12,stack bytes+16,name-sized gap8bytes+20,buffer pointer+28. Первые 32 bytes являются наблюдённым packet prefix; имя creator не копирует.

1. Attr проверяется against invalid mask `FFFFFCDE`, literal32FC (`defcffff`). Разрешён complement **0x321**; любой иной bit даёт−11. Это включает language attribute0x1, USERBUF0x20 и RNG mask0x300, но не DSNAME0x40.
2. `priority−1` unsigned должен быть<32: external range1..32. Иначе−17.
3. Signed stack size должен быть≥256 (`2EDC`, `010c50e3`). Иначе−17.
4. Observed size alignment задаётся `2EE4..2EF0`. Для обычных размеров это ceil(size/8)*8. При USERBUF0x20 rounded size обязан совпасть с input, иначе−17; buffer читается packet+1C. **Base pointer NULL/alignment/accessibility и entry mapping в просмотренном creator не проверяются.** Это не доказательство допустимости ошибочного buffer: поздние frame stores могут fault.
5. Без USERBUF вызывается allocator4478 с rounded size; returnNULL даёт−33. Только после успешного stack получения начинается critical section и снятие первого TCB из free queue.
6. Если free queue пуста, результат−34. Critical section завершается, затем **только для allocated stack** вызывается free4514; caller-owned buffer не освобождается.
7. У TCB устанавливаются exinf, stored attrs=`packet.attr & ~0x300`, entry, initial priority−1, aligned size, stack top=`base+size`, initial/current sysmode1. `2F9C`, bytes `670200eb`, вызывает dormant3940; возвращается положительный ID из TCB+8.

Функция не проверяет NULL packet до его разыменования. Huge-size arithmetic нельзя заменять безоговорочным 64-bit ceil: exact ARM ADD/ASR/LSR/BIC для size=`7FFFFFFF` выдаёт`80000008` после wrap/correction. Это не доказательство успешного giant allocation; модель сохраняет машинный результат. В собственной безопасной реализации следует явно ограничить размер до арифметики и документировать более строгую валидацию.

Два allocator hooks восстановлены по code behavior, не полностью доказаны как вся malloc implementation:

- `4478(size) -> pointer/NULL`: minimum16, alignment8, free-block search/split, critical5384/5394. Это internal heap, global state через`C15CA5CC`.
- `4514(pointer)`: metadata читается по pointer−8, освобождение/соседнее coalescing и вставка free block; NULL не имеет подтверждённого допустимого контракта.

## Start/delete/terminate: ошибки и состояния

| Операция | State0 | State8 dormant | State1/2/4/6 alive |
|---|---|---|---|
| Start312C | −42 | 0; ready1, frame r0=startarg,r1=exinf | −41 |
| Delete3048 | −42 | 0; free owned stack, free-TCB tail, state0 | −41 |
| Terminate33E0 | −42 | −41 | 0→dormant8, **если klocked bit1=0**; иначе−41 |

Все ошибки здесь — raw signed values, соответствующие micro flat E_NOEXS/E_OBJ. Invalid ID даёт−18. Nonself guard имеет конкретный контекстный порядок:

- При nesting<=0 и current!=NULL, ID0 отвергается−41, затем проверяется1..500; numeric ID current тоже−41.
- При nesting>0 либо current=NULL ID0 проходит range check и получает−18; numeric ID current не сравнивается и может быть принят.

Это наблюдаемое поведение, а не обещание, что все эти вызовы разрешены любой interrupt API/spec. Состояние/ID проверяются под critical section; scheduling decision после операции зависит от old masks/current/next/nesting/dispatch-disabled, см. [dispatcher contract](DISPATCH_CONTRACT_RU.md).

Start пишет только saved-frame+0/+4 и вызывает39B0 (`31D8`, `f40100eb`). Stack не выделяется повторно. Dormant3940 уже подготовил PC/CPSR/context_mode. Та же задача после exit или terminate запускается с entry, а не с прежнего continuation — при условии сохранённого dormant frame.

Delete3008 проверяет stored attr0x20 (`3014`, `200010e3`): kernel-owned buffer=`stack_top−stack_size`, затем free4514 (`3024`, `3a05000b`); для USERBUF free пропускается. Узел appended в free queue tail, state0. Остальные TCB bytes не очищаются полностью. IDs переиспользуются; generation protection в этом ID API не установлена.

## Termination cleanup: нельзя подменять ready-remove

`3224` получает TCB pointer, предполагая critical section caller:

- При state1 вызывает ready-remove3A14; тот обновляет bitmap/minimum/next и специальные lock-ready поля.
- При state&2 (2 или6) unlink embedded timer links+4C/+50, если не self-linked; затем unlink TCB queue0/4, если не self-linked. После этого берёт wait-spec=`TCB+28`, release callback=`WSPEC+8`, и при nonNULL выполняет BLX(callback) с TCB вr0 (`3290`, `31ff2f11`). Ошибка в *wercd здесь не записывается: задача завершается, а не возвращает результат своего ожидания.
- Для suspend4 нет этих двух ветвей. Во всех случаях tail-call4700 (`329C`, `170500ea`) обрабатывает held-mutex list черезTCB+68. Он может передать mutex следующему waiter, разбудить его через3CF0 и корректировать priority через3AD0. Нельзя заменять его очисткой pointer без освобождения объектов.

После cleanup terminateother вызывает3940: state8, priority/base reset, sysmode reset, clear lock flags0/1, wake/suspend/error words0, mutex listNULL, saved frame=`stack_top−76`, initial context_mode0,CPSR13/33,PCentry&~1. **Stack сохраняется**. Во время обычной API-функции current pointer остаётся прежним; next может измениться из ready/mutex hooks, затем вызывается normal dispatcher при допустимости.

Bootstrap edge: API exit gate не проверяет current!=NULL. При currentNULL,nextnonnull, old I/F=0,nesting<=0,disabled0 он мог бы вызвать normal4E18 с invalid current. Штатный startup маскирует IRQ/FIQ внешним5384 в198988 и затем выполняет force-first dispatch. Собственный lifecycle обязан явно отделить bootstrap publication от normal reschedule, а не считать gate универсально безопасным.

## Self exit и self delete: отдельный non-returning путь

`32A0` и`3350` при nesting>0 либо current=NULL вызывают fail-stop53AC (`feffffea`, branch на себя). Они не возвращают обычный−25. Software dispatch-disabled!=0 **не отвергает self exit** в просмотренном machine code: обе ветви приходят к masking и cleanup; лишний MRS в разрешённой ветви не меняет outcome.

Exit32A0 резервирует дополнительную dummy stack area0x1C; после cleanup выполняет dormant seed и через literal3338 передаёт управление **force-dispatch4DF4**, без сохранения старого контекста. Это согласуется с upstream защитой active stack от make_dormant writes. Exd3350 выполняет cleanup→delete3008→force-dispatch через literal33D4.

**Критичный ownership порядок:** exd освобождает собственный active stack, ещё выполняя несколько инструкций/returns на нём, под masked IRQ/FIQ; затем force-dispatch загружает bootstrap stack и очищает current до разрешения interrupts. В этой цепочке нет новой allocation между free и bootstrap switch. Нельзя переносить это механически в произвольный C runtime и продолжать обычные операции на освобождённом stack.

Для собственной реализации нужны явные bootstrap/retirement semantics: переключиться на служебный stack перед освобождением либо передать stack в retired list и освобождать после ухода. Это собственный выбор реализации с тем же observable ownership outcome, не заявление byte-identical ordering. После exit/exd нужен first-dispatch/noreturn, **не normal dispatch**, который попытался бы снова сохранить dead task и freed stack.

Дополнительный edge для полного IRQ audit: numeric ID interrupted current допускается nonself guard при nesting>0. Terminate может тогда пересоздать dormant frame, а последующий interrupt-return shared continuation4E2C потенциально записывает saved SP interrupted current снова. Полная exception normalization здесь не исследована; это открытый interaction case для CPU replay, не установленный vendor bug.

## Отличия от доступного upstream

Официальные pinned commits и source SHA приведены в [upstream matching report](TKERNEL_UPSTREAM_MATCH_RU.md). Сравнение текущего μTK3 `kernel/tkernel/task_manage.c:29–123,130–155,190–211,245–341` подтверждает характерный lifecycle graph, USERBUF ownership, двухчастный cleanup и non-returning force dispatch. `task.c:84–108` объясняет dormant resets; `winfo.h:136–142` — WSPEC callback layout. Однако exact source identity не следует:

- Factory own-stack минимум 256 и alignment-before-USERBUF equality; μTK3 creator добавляет DEFAULT_SYS_STKSZ для allocated stack и имеет иные configurable checks.
- Factory stored attrs снимают RNG0x300; текущий μTK3 сохраняет raw attr. DSNAME/packet conditional-layout contradiction остаётся.
- Factory TCB stride74, context+70, timer event64; текущий μTK3 layout другой.
- Factory exd invalid task context уходит fail-stop; текущий μTK3 guarded source может вывести сообщение иreturn. Значение CHK_CTX/config и версия существенны.
- Нет основания переносить текущие upstream allocator, mutex, user/SVC stack, resource-group или CPU cleanup реализации без отдельного контракта.

## Следующий собственный component: конкретные обязанности

Следует создать **собственные** task-manager structures; vendor TCB offsets нужны как oracle, а не как обязательный layout нового kernel. Компонент должен связать уже имеющиеся own context seed, ready queue и dispatcher:

1. Free TCB pool с понятным ID range/reuse; create с rollback ownership, priority/state/stack metadata, checked size arithmetic.
2. Stack hooks `allocate(size,alignment)` / `release_owned(base)` и явно отмеченное external-buffer ownership; never free caller buffer, never freeNULL, release exactly once.
3. Atomic create/start/delete state transitions; dormant seed и start args; ready membership соответствуетstate1; next пересчитывается, current меняется dispatcher.
4. `cancel_wait(task)` должен снять timer/object links и выполнить действительный release-hook; `release_mutexes(task)` должен реально передать/разбудить waiters и обновить priorities. Отсутствующие hooks нельзя заменять успешным no-op. До реализации этих объектов допустим только явно ограниченный lifecycle scope без WAIT/held locks/special kernel-lock queues.
5. Self-exit/delete требуют noreturn bootstrap switch и явного stack retirement. Dormant seed для dying current не должен разрушить ещё используемый call stack.
6. Enter/leave-critical hooks и scheduling gate должны сохранять observed mask distinctions; IRQ termination-of-current interaction необходимо закрыть отдельным replay case.

Минимальные meaningful tests следующей реализации: create-owned/external; allocator fail и pool exhaustion без leaks; invalid attrs/priority/size/ID; start twice; exit→start с новым startarg; deletealive reject; terminateREADY→dormant безstackfree; USERBUFdelete безfree; owneddelete exactly once; IDreuse; queue/current/next invariants; WAIT/mutex cleanup либо явныйunsupported результат; self-exd с физическим уходом на bootstrap доreuse старогоstack. Ни один математический case этого документа не доказывает, что эти executable tests уже выполнены.
