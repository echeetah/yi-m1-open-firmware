# Timed semaphore: finite contract model

This is a mathematical model of the observed factory contract. It imports no own-firmware C implementation and no vendor/upstream source. It does not execute ARM, establish ABI equivalence, or prove that every abstract task scheduling choice occurs in the camera.

## Reproduce

Download the official release asset into a temporary directory:

```sh
curl --fail --location --output /private/tmp/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
python3 open-firmware/tools/sem_model/run.py \
  --java /opt/homebrew/opt/openjdk@21/bin/java \
  --tlc-jar /private/tmp/tla2tools.jar \
  --output open-firmware/evidence/sem-deep/model
```

The runner rejects any jar SHA-256 other than `15d103b7e5617780bcc904c0af12f1ad242e2b345c0301136c5be4588f17edac`. Actual TLC identifies itself as `TLC2 Version 2026.10.15.145915 (rev: 932d35e)`; retain both asset URL and digest rather than infer a version from the filename. The audited host Java is Homebrew 21.0.11. A different installed Java path can be supplied; its actual version is recorded.

`SemWait.tla` and `explore.py` separately implement the same transition relation. `run.py` checks every reachable state in each with breadth-first search, verifies all invariants, and requires exact agreement on distinct-state and transition counts. This is tool/implementation diversity, not a second independent expert's reconstruction. Agreement of graph cardinalities is a cross-check, not a proved bisimulation or equality of the two transition graphs. Python uses exact immutable-state equality; TLC uses fingerprints and reports its collision estimate in each log. No symmetry reduction, state constraint, depth truncation or random sampling is enabled. `CHECK_DEADLOCK FALSE` is intentional: terminal states are expected and no liveness claim is made.

## Exact finite bounds

Two tasks; one semaphore; initial count 0; maximum 3; each task invokes wait at most once; requests 1..3; timeout choices forever (-1), 1, 2. Four attribute combinations: FIFO/priority, head fairness/bypass. Both priorities range independently over 1..2. Logical clock starts at 0 and ends at 3; deadline is `now + timeout + 1`. The total amount of accepted signals is at most 4. Delete occurs at most once, with no object recreation. Task termination is allowed before wait, during wait, or after completion before resume. Returned tasks do not re-enter or terminate in this model.

The bound on the clock excludes later expirations of waits started near its end. The signal budget excludes longer repeated producer histories. There is no 64-bit wrap, no overflow arithmetic, no suspended task, no dynamic priority, no task/object ID reuse, no mutex/driver, no repeated wait invocation or pointer corruption. Signal overflow is disallowed as a state-changing action, matching the observed no-change error; public invalid-argument/context errors are outside this model.

## Atomicity and scheduling assumptions

Wait insertion, signal scan, delete and waiter termination/release are atomic contract actions. Tick is split into Tick, zero or more Expire, TickEnd to expose timeout order; **all other APIs are disabled during this drain**. Stable deadline insertion preserves order for equal deadlines. These are assumptions to validate against factory critical-section and IRQ masking instructions; the abstract proof does not establish them.

Resume is a separate nondeterministic eligible-task action. It tests completion bookkeeping and cancellation-before-resume. It does not model scheduler priority selection, ready queue ordering, saved registers or stack frames. Thus it overapproximates scheduling; candidate traces require concrete scheduler replay before being called reachable machine executions. Only object wait queue and timer membership/order are represented explicitly. Ready phase means eligible to resume, not a proved ARM ready-list layout.

A successful semaphore grant is permanently charged to `granted`, even if that task is terminated before resume. Semaphore count has no automatic ownership return. Conservation is `count + granted = accepted_signal_total`. On delete the abstract ledger retains the old count for this invariant; a deleted factory object's residual bytes have no public resource meaning.

## Invariants and controls

Nine properties: counter bounds/conservation; unique wait membership; finite-wait timer membership; no waiters on deleted object; at most one finish/resume per invocation; ready/returned has result; stable timer deadline order; priority wait order; no satisfiable waiter after a completed release scan under the applicable fairness policy. `ReleaseProgress` is an immediate postcondition, not eventual scheduling fairness.

The runner also applies three deliberate semantic mutations to both independently implemented models. It requires TLC to report the intended violated invariant and Python to produce a minimal BFS counterexample: double finish, stale timer after completion, omitted release-hook rescan.

Output `*.paths.json.gz` stores shortest candidate paths chosen for detailed event/outcome classes, not every possible path. Exhaustive checking is over all reachable states and outgoing transitions, not merely these exported witnesses. Read with Python `json.loads(gzip.decompress(path.read_bytes()))`. Python task IDs are 0,1; TLA+ task IDs are 1,2.
