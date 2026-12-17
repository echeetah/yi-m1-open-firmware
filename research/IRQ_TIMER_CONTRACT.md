# IRQ and system-tick contract — 17 October 2026

## Result

The factory bytes now provide a concrete chain from the raw IRQ vector to the software tick counter, plus timer/controller MMIO sequences. **`0x55B0` configures a timer channel; the IRQ binding is `0x5C50 -> 0x51C8`.** These functions should not be collapsed into one “IRQ registration” API.

The initializer advertises a **12,000,000-count/s timer source**, divides it by 1,000 and programs count **12,000**. Together with one software-counter increment per callback, this supports an **intended nominal 1 ms tick**, not 10 ms. The timer clock has not been measured, the CPU clock is not established by this constant, and the hardware count/reload semantics remain unverified. No firmware instructions were executed during this investigation.

Evidence and reproduction:

```sh
python3 open-firmware/tools/trace_interrupts.py > open-firmware/evidence/irq-timer/summary.json
```

- [`contract.json`](../evidence/irq-timer/contract.json): source identities, raw section provenance, observations and derived values.
- [`disassembly.txt`](../evidence/irq-timer/disassembly.txt): bounded raw ARM disassembly with resolved literals.
- [`vector.raw.bin`](../evidence/irq-timer/vector.raw.bin), [`itcm.raw.bin`](../evidence/irq-timer/itcm.raw.bin), [`syscall.raw.bin`](../evidence/irq-timer/syscall.raw.bin): exact uncompressed factory bytes.

Only the selected corrected `.text` / `.data` software-model artifacts and raw factory container were read. No camera, network, active REA session, configuration, SD card or Flash operation was used.

## 1. Identity and low-memory mapping

The source container is `agent-tasks/work/unpack_original/firmware.bin`, SHA-256 `360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2`. It is parsed by the new container parser, including envelope SUM checks; `.secinfo` is parsed by pointer-linked records rather than a guessed record stride.

| Runtime section | Runtime VMA | Main-body offset | Exact size | Provenance |
|---|---:|---:|---:|---|
| `.vector` | `0x0000` | `0x0000` | `0x44` | raw, uncompressed |
| `.itcm` | `0x0080` | `0x0080` | `0xEC` | raw, uncompressed |
| `.syscall` | `0x1800` | `0x1800` | `0x0C` | raw, uncompressed |
| `.text` | `0x2000` | compressed source at `0x2000` | `0x43D478` decoded | sequential model |

Raw vector SHA-256: `f40f38d73203a748bd5b09e82aed1d02d68ef3097d9bba74920d968394e7dc12`; raw ITCM SHA-256: `098d79d1bccb696a705063ac82a0f0c25fb676f0e836ed7f743fd95805125b0b`.

Corrected `.text` SHA-256: `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65`; corrected `.data`: `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4`. A source identity mismatch causes the fixed-address trace to refuse the `.text` input. Raw descriptor load/runtime links establish the file mapping; this is not proof of a particular chip model or live mapping state.

The IRQ vector at **`0x18`** contains `18 f0 9f e5` / `ldr pc,[pc,#0x18]`; its literal at **`0x38`** is **`0x5074`**. Thus this IRQ entry resides in `.text`, not inside the raw `.itcm` helper region. The `.itcm` bytes include mask/control helpers, a context-switch helper around `0x138`, a decrement busy loop at `0x150`, and a CP15 wait operation at `0x15C`. Their exact CP15 hardware behavior still depends on the CPU identity and configuration.

## 2. Two interrupt tables and a timer-channel table

The timer chain is:

```text
raw IRQ vector 0x18
  -> 0x5074 IRQ entry
  -> 0x5E94 reads controller index
  -> C15CB6E4[index] = 0x4ECC for controller slot 4
  -> 0x4ECC context wrapper
  -> C15CB2D8[index] = 0x5490 for controller slot 4
  -> 0x5490 timer-pending demultiplexer
  -> C14DE44C[channel] = 0x4DB8 for timer channel 0
  -> 0x4DB8 tick callback wrapper
  -> 0x41C8 software tick / expiry processing
```

This chain follows positive code and pointer evidence:

- `0x5AE8` binds the interrupt-controller base **`0x22800000`** to RAM `0xC14DE47C`.
- `0x5E94` returns `read32(0x22800000) & 0x7F`.
- IRQ entry `0x5074` calls it, invokes the controller clear routine `0x5E18` for the returned index, and dispatches through `0xC15CB6E4 + index*4`. The code explicitly skips dispatch for numeric value `0x1F`. Its hardware meaning is unknown; do not relabel this as a verified external interrupt line or universal spurious-interrupt encoding.
- Timer-module initializer `0x54EC` calls `0x5C50(4, 0x5490)` at `0x5554`.
- `0x5C50` constructs a registration packet `{attribute=1, callback=0x5490}` and calls `0x51C8`.
- `0x51C8`, attribute 1, stores the callback in **secondary** table `0xC15CB2D8[index]` and installs wrapper `0x4ECC` in **primary** table `0xC15CB6E4[index]` for indexes below `0x80`. Indexes at/above `0x80` choose another wrapper (`0x4EC4`); the hardware controller API separately validates indexes below `0x80`.
- The primary table pointer is independently present in initialized `.data` at `0xC09B0030`.
- Timer configuration `0x55B0` stores the timer-channel callback at `0xC14DE438 + 0x14 + channel*4`, hence **`0xC14DE44C`** for channel 0.

**Controller slot 4 and timer channel 0 are different indexes.** The first is the observed numeric IRQ registration slot; the second is one of eight timer channels. No physical IRQ pin identity is inferred.

## 3. Exception entry and return are part of the driver contract

IRQ entry `0x5074` first subtracts 4 from LR, then saves LR, IP, SPSR, r3, and r0–r2. It temporarily pushes the controller index while clearing that index, then restores the original r0–r2 **before** the primary callback dispatch.

Consequently, the primary wrapper enters with four words remaining on the IRQ stack: saved r3, saved SPSR, saved IP and corrected return PC. Wrapper `0x4ECC` again saves r0–r2, computes its index from `(ip - 0xC15CB6E4)/4`, sets r0 to that index and r1 to `sp+0x10`, which points to the saved SPSR in the outer frame. It switches/masks the processor control state, preserves additional state, increments a nesting counter at `0xC14DE434`, calls the secondary handler, then reverses this machinery.

Return path `0x4F4C` contains IRQ/SVC mode handling and scheduler checks. Its final restoration uses `msr spsr_fsxc,ip` and `ldm sp!,{ip,pc}^`. A replacement must implement a valid exception-return ABI and scheduler handoff. Calling the secondary handler as an ordinary C function while discarding the exception frame is insufficient. This report does not invent a complete C struct for the stock task context.

The corrected bytes matter here:

| VMA | Old saved dump | Corrected model | Consequence |
|---|---|---|---|
| `0x5084` | `9f102de9`, pushes r0–r4,r7,ip | `00102de9`, saves only IP | old exception-frame reconstruction is wrong |
| `0x50C4` | `bxle r3` | `bx r3` | actual dispatch is unconditional at this site |
| `0x4F1C` | `bxle ip` | `bx ip` | actual secondary dispatch is unconditional |

The full trace JSON preserves 16 differing words across the selected windows; constant-pool changes must not automatically be treated as executable-instruction changes.

## 4. Timer query, descriptor, and intended timing

Timer initializer **`0x4074`** clears two 64-bit software state pairs, initializes the timer-list sentinel at `0xC15CA5BC`, and queries timer information via **`0x557C(0, &info)`**. The query accepts channel indexes below 8 and writes:

| Query field offset | Value observed in code |
|---:|---:|
| 0 | `0x00B71B00` = 12,000,000 |
| 4 | `0x00FFFFFF` |
| 8 | 8 |
| 12–13 | zero bytes |

The meaning “advertised timer source frequency / maximum count / channel count” is inferred from how these fields are consumed, not measured from hardware. It is **not a CPU frequency report**.

At `0x40B0`, r0=1,000 and r1=query field 0. The division helper `0x18E814` uses **r0 as divisor and r1 as dividend**, returns the quotient in r0 and remainder in r1: it copies r0 to the shifted divisor, subtracts it from r1, accumulates quotient bits in r3 and finally moves r3 to r0. Treating this as an ordinary AAPCS `r0/r1` division reverses the result.

The resulting channel-0 descriptor passed to `0x55B0` is:

```text
+0x00: 12000       (12,000,000 / 1,000)
+0x04: 0x4DB8      (callback)
+0x08: 0x37        (auxiliary numeric field, value 55)
+0x0C: 0           (two option bytes are zero)
```

The initializer also computes `12,000,000 / 1,000,000 = 12` and stores it at `0xC1400014`. That is a separate derived calibration constant. A physical microsecond interpretation depends on the actual timer source.

In the observed `0x55B0` path, count must be nonzero and below `0x1000000`, channel must be below 8, and the callback/option fields are validated. The auxiliary value 55 is range checked when a callback is supplied; this trace does **not** establish its hardware name or that it is written as a timer IRQ priority.

The channel control word for this descriptor is **`(12000 << 8) | 0x50 = 0x002EE050`**. The count is packed directly; no subtraction of one occurs in this function. Whether the peripheral counts N or N+1 cycles, has a prescaler, or reloads automatically cannot be established solely from that encoding. Therefore the supported timing claim is **intended nominal 1 ms / 1 kHz**, conditional on the advertised frequency and register semantics. Neither 10 ms nor an exact measured 1 ms period is established.

## 5. Concrete MMIO sequences

Names such as “pending”, “clear”, “enable” and “clock preparation” below are **inferred from usage**. Addresses, masks, values, access widths and instruction order are observed in static code. A matched chip TRM is still required to fix register names, reserved-bit rules and peripheral semantics.

### Controller initialization (`0x5B0C`)

1. Helper `0x5878`: 32-bit read/OR/write at `0x300021B0` with mask `0x10`, then at `0x300021B4` with mask `0x100111`.
2. Bind controller base `0x22800000`; initialize the RAM callback table entries to zero.
3. For 128 indexes, `0x5BCC` writes a packed byte value `0x6E` into register words beginning at `0x22800034`, four indexes per word. This resembles per-index priority configuration; that field name is inferred.
4. Set bit mask `0x02000000` in controller register `0x22800000`; clear mask `0x40000000`; replace mask `0x007F0000` with `0x007F0000` through the observed helper calls.
5. Write zero to controller offsets `+0x24,+0x28,+0x2C,+0x30`, `+4,+8,+0xC,+0x10`, and `+0xB4` through `+0xE4` in four-byte steps.
6. Write **1** to `0x228001A0`.

These are the native sequence, not a guarantee that every write is necessary or safe on a differently initialized target.

### Timer module and channel-0 setup (`0x54EC`, `0x55B0`)

1. Helper `0x58AC`: read/OR/write `0x300021B0 |= 0x1010`, then `0x300021B8 |= 0x10`.
2. `0x5AAC` binds channel registers to **`0x22810000`**, eight channels with stride **16**. It binds the shared status-like block to **`0x22810080`**. Other addresses `0x22910100`, `0x22910200`, `0x22A10300`, `0x22A10400`, `0x22B10500`, `0x22B10600` are stored in adjacent RAM fields, but their precise roles are not needed by this traced tick setup and remain unlabeled.
3. For all eight channels: write 0 to `channel_base+8`, then `0x40` to `channel_base+0`.
4. Clear controller slot 4 with write **`0xFFFFFFEF`** to **`0x22800004`**, bind the two-level callback chain, then read/OR/write **`0x22800024 |= 0x10`**.
5. For channel 0, write **`0x002EE050`** to **`0x22810000`**.
6. Store callback **`0x4DB8`** in RAM **`0xC14DE44C`**; set its bit in the software enabled-channel mask **`0xC14DE438`** under processor IRQ/FIQ masking.
7. Write **`0xFFFFFFFE`** to shared register **`0x22810084`**.
8. Write **1** to **`0x22810008`**.

### Interrupt-time acknowledgement (`0x5074`, `0x5490`)

- IRQ entry obtains index from `read32(0x22800000) & 0x7F` and calls `0x5E18(index)`, which writes `~(1u << (index & 31))` to `0x22800004 + 4*(index/32)` for valid indexes.
- Timer demux reads `read32(0x22810084) & read32(0xC14DE438)`.
- For a nonzero masked bitmap, it writes its **bitwise complement** back to `0x22810084` **before** iterating callback bits from low to high.
- It calls nonnull per-channel callbacks from `0xC14DE44C + channel*4`.
- After that batch, it again calls `0x5E18(4)` and rereads timer pending state, looping until no enabled bits remain.

The complement-write pattern supports a write-zero-to-clear interpretation, **not** the common write-one-to-clear assumption. Copying a generic W1C acknowledge routine would change the native access pattern. Exact clear semantics still require register documentation or measured behavior. No explicit per-period timer count rewrite appears in the no-expired-software-callback path; recurring tick behavior therefore depends on the peripheral configuration/reload semantics.

## 6. Software tick and timeout units

`0x4DB8` masks IRQ/FIQ, increments the nesting count at `0xC14DE434`, calls `0x41C8`, then decrements the nesting count and restores the saved mask bits.

`0x41C8` loads the pair at **`0xC15CA5B4`**, adds **1** to the low word with carry into the high word, and stores it back. **This is a software-maintained 64-bit tick counter, not a hardware counter register.** It advances once per callback execution. No recovery of the number of coalesced hardware timer events was established in this chain.

Timer nodes have this observed lower-level layout:

| Offset | Role inferred from operations |
|---:|---|
| 0 | next link |
| 4 | previous link |
| 8 | absolute deadline low word |
| 12 | absolute deadline high word |
| 16 | callback pointer |
| 20 | callback argument |

`0x4148` stores the callback/argument and schedules a signed relative timeout as **`deadline = current_tick + relative + 1`**, using 64-bit arithmetic. Relative **−1** takes a self-linked/infinite path without insertion. `0x40FC` inserts into the ordered queue headed by `0xC15CA5BC`. Tick processing removes nodes when their deadline is no later than the current software tick and invokes callback(argument).

At current tick 100, relative 0 gives deadline 101; relative 1 gives deadline 102; relative 10 gives deadline 111. This is the low-level insertion contract. Higher-level delay/semaphore/cyclic APIs may validate or adjust their arguments; their complete user-visible rounding semantics are not established here. The nominal millisecond interpretation comes from timer configuration, not from the 64-bit arithmetic itself.

The older `agent-tasks/work/track11_uitron_sdk.md` labels `0xC15CA5B4` “64-bit Hardware System Tick Counter (1 ms resolution)”. The address and intended tick scale are supported; **“Hardware” is incorrect for this RAM counter**, and actual resolution/accuracy was not measured. A bounded search of the research files found no primary basis for a 10 ms system ticker.

## 7. What blocks an open IRQ/timer driver now

The remaining work is more specific than “find a timer address”:

1. **Peripheral identity:** identify the exact controller/timer block or obtain a matched TRM for `0x22800000` / `0x22810000`. Confirm complement-clear semantics, control bits `0x40/0x10`, start register `+8`, count width, count-vs-count+1, auto-reload and clock-source selection.
2. **Exception ABI:** implement an independently authored IRQ entry/return with SPSR, banked stacks, register preservation, nesting and task-switch handoff. The corrected instruction evidence invalidates an old frame derived from the corrupt dump.
3. **Board clock setup:** preserve the observed preparation order or establish a documented alternative. Advertised 12 MHz is not a measured clock or a CPU identification.
4. **Callback lifecycle:** separate controller slot registration, wrapper dispatch and per-timer-channel callbacks; support stop/unregister and stale-pending clearing under IRQ masks.
5. **Timeout model:** test 64-bit rollover, ordering, relative 0/1, −1, callback removal and interrupt-context callbacks in a host model. Validate higher-level API rounding separately.
6. **Controlled runtime acceptance:** capture the first timer interrupt and its period, verify pending clears, repeated interrupts, stop/restart, and task wakeup. No such hardware evidence is present in this pass.

The static contract is now sufficient to write focused host models and a board-specific driver skeleton with explicit unknowns. It is not sufficient to assert a bootable open kernel on the camera, nor to execute these MMIO writes automatically.
