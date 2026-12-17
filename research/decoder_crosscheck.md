# Independent LZSS model crosscheck — 17 October 2026

## Result and evidence boundary

A new, small C decoder agrees byte-for-byte with the earlier Python sequential model over the **exact section output lengths in factory `.secinfo`**. It disagrees materially with the saved project decoder outputs. Three independent structural checks favor the sequential model: a coherent startup zero-fill loop, a completely bounded RIFF/WAVE resource with consistent PCM fields, and two identity lookup tables.

This is stronger evidence than two decoders merely agreeing: the format and code invariants were checked independently of the LZSS token rules. It still **does not establish the silicon decoder's behavior**. No firmware or extracted code was executed, no device was contacted, and no original artifact or previous audit file was modified. The embedded WAVE was parsed as bytes, not played.

Evidence:

- [`factory_crosscheck.json`](../evidence/decoder-oracle/factory_crosscheck.json): input/section/source hashes, exact bounds, token statistics, output hashes, comparison with earlier sequential artifacts.
- [`structural_crosscheck.json`](../evidence/decoder-oracle/structural_crosscheck.json): exact code/resource/table offsets and old/new bytes or fields.
- [`startup_disassembly.txt`](../evidence/decoder-oracle/startup_disassembly.txt): Capstone ARM disassembly of both startup loops, including full target SHA-256 identities.
- [`test_results.txt`](../evidence/decoder-oracle/test_results.txt), [`sanitizer_results.txt`](../evidence/decoder-oracle/sanitizer_results.txt): all 12 tests passed normally and with AddressSanitizer + UndefinedBehaviorSanitizer.

## Reference decoder contract

Implementation: [`tests/oracle/lzss_ref.c`](../tests/oracle/lzss_ref.c). “oracle” in the directory name means an independent **software test model**, never a hardware oracle.

```c
int yi_lzss_decode(const uint8_t *src, size_t src_len, uint8_t *dst,
                   size_t expected_len, struct yi_lzss_stats *stats);
```

The destination has capacity `expected_len`; source and destination must not overlap. State is a local 4096-byte **zero initialized** ring, initial write cursor `0xFEE`. Flags are consumed least significant bit first: 1 is a literal, 0 is a two-byte reference encoding a 12-bit ring index and a length of 3–18. Each reference byte is read and immediately written before the next reference byte is read, including overlap and ring wrap.

There is no all-zero input heuristic or implicit end marker. Successful return means only that the caller's output bound was reached. Source bytes after that point remain unexamined. Truncated flags/literals/reference pairs return an error; the CLI does not create an output file on that error. A backreference crossing the output bound consumes its complete compressed token but clips output and reports the omitted-byte count in `clipped_final_token`. This policy is an explicit safety/analysis contract, not a discovered claim about hardware termination or validity. The caller can reject clipping if required.

CLI:

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 open-firmware/tests/oracle/lzss_ref.c -o /tmp/yi-lzss-ref
/tmp/yi-lzss-ref INPUT OUTPUT EXPECTED_LENGTH_DECIMAL
```

Exit codes: 0 = output bound reached, 2 = invalid invocation/length, 3 = truncated compressed input, 4 = allocation or file I/O failure. JSON stdout reports status, source bytes consumed, output bytes produced, literal/reference counts and final clipping. Neither success nor the clipping counter is an integrity check: a bit-flipped literal can remain a syntactically valid stream.

## Test vectors

Runner: [`tests/test_oracle.py`](../tests/test_oracle.py), standard-library `unittest`, with an existing C compiler. The test suite does not depend on the root Python codec. It compiles its own executable into a temporary directory and uses separate input/output files.

| Property | Compressed bytes | Expected output / result |
|---|---|---|
| Literals, partial flags | `ff 41 42 43` | `ABC`, consumed 4 |
| Initial zero ring | `00 00 00` | three zero bytes |
| Self overlap | `01 41 ee ff` | 19 copies of `A` |
| Ring wrap + overlap | `ff ABCDEFGH ff IJKLMNOP 03 QR fe f3` | `ABCDEFGHIJKLMNOPQRQRQRQR`, 24 bytes |
| Zero flags are data | 17 zero bytes | 24 zero bytes; no guessed terminator |
| Empty output bound | empty input, bound 0 | empty output, consumed 0 |
| Unused flag bits | `ff 41`, bound 1 | `A`; unused flag bits do not demand more input |
| Explicit output clipping | `01 41 ee ff`, bound 3 | `AAA`; consumed 4; clipped count 16 |
| Truncated input | empty; flags only; incomplete reference; insufficient tokens | error, no output file |
| Undetectable corruption | literal `A` changed to `B` | syntactically valid `B`; no integrity guarantee |

Factory tests bind both source and output to descriptors, rather than the padded slot sizes:

| Section | `.ROM.*` compressed size | Exact output size | Old saved dump size | Different common bytes vs saved dump | C output SHA-256 |
|---|---:|---:|---:|---:|---|
| `.text` | 3,117,328 | 4,445,304 | 4,445,305 | 8,142 | `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65` |
| `.rodata` | 4,124,556 | 5,703,196 | 5,703,198 | 795,553 | `128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea` |
| `.data` | 116,801 | 339,536 | 339,542 | 171,337 | `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4` |

The three C outputs equal the corresponding prefixes of `agent-tasks/audit-2026-10-16/repack_original_{text,rodata,data}_sequential.decompressed`. Each reaches the exact section length with **zero clipped bytes**, consuming one byte less than its `.ROM.*` source bound. That last byte is retained explicitly as `unconsumed_bounded_source_hex` in JSON. Its purpose is not inferred as a terminator; the explicit output bound stops decoding first.

## Structural discriminator 1: startup zero-fill block

In the new `.text` model, VMA `0x20A0` computes `r2 = r1 - r0`; `0x20A8..0x20C4` sets `r4-r9`, `ip`, and `lr` to zero. VMA `0x20CC..0x20E8` then contains eight identical instructions:

```arm
stm r0!, {r4, r5, r6, r7, r8, sb, ip, lr}
```

Eight registers × four bytes × eight stores = **256 bytes**, exactly the `subs r2,r2,#0x100` at `0x20EC`, followed by `bhs #0x20CC`. The initial branch at `0x20C8` tests the length before entering the block. This is a coherent bounded zero-fill implementation, with smaller remainder loops after it.

The saved project dump agrees on the prologue and length test, but after the first two stores its same block contains `msr cpsr_c,#0xD1`, `ldr sp,[pc,#0x128]`, `msr cpsr_c,#0xD2`, and words Capstone cannot decode as ARM instructions. These bytes resemble the processor-mode setup at the start of `.text`, copied into the middle of a zero-fill loop. They cannot implement the same 256-byte zero-fill contract and would alter processor mode/stack if executed. The assertion here is code consistency under the independently inferred loop contract; no runtime trace of either block was acquired.

## Structural discriminator 2: complete RIFF/WAVE resource

`.rodata` file offset `0x19ECA8`, VMA `0x005DE4A8`, begins a `RIFF` / `WAVE` resource with declared RIFF length 143,398. The new model's chunk walk is:

| Offset in `.rodata` | Chunk | Length |
|---|---|---:|
| `0x19ECB4` | `fmt ` | 16 |
| `0x19ECCC` | `data` | 143,316 |
| `0x1C1CA8` | `LIST` | 38 |

The walk ends exactly at declared end `0x1C1CD6`, with no out-of-bounds chunks or remainder. PCM fields are format 1, mono, 48,000 samples/s, 16 bits/sample, block align 2, average rate 96,000 bytes/s. Both `block_align = channels × bits / 8` and `average_rate = sample_rate × block_align` hold.

The saved dump's **first** `fmt ` chunk length is 1,577,080,336, exceeding the whole `.rodata` section and the declared resource. Thus the resource fails a format bounds check before any waveform interpretation. A direct header read also gives implausible changed PCM values, but the bounds contradiction alone suffices to reject it as the same valid resource. Chunk-size and PCM invariants follow primary [Microsoft RIFF documentation](https://learn.microsoft.com/en-us/windows/win32/xaudio2/resource-interchange-file-format--riff-) and [WAVEFORMATEX field requirements](https://learn.microsoft.com/en-us/windows/win32/api/mmeapi/ns-mmeapi-waveformatex).

The evidence folder includes the parsed 143,406-byte `embedded_wave_c_model.wav`. It is a derived data artifact from the unverified software model; no camera audio playback behavior is claimed.

## Structural discriminator 3: identity tables

The C model produces exact 256-byte sequences `00 01 02 ... FE FF` at:

- `.rodata` file offset `0xEBE2A`;
- `.data` file offset `0x2D592`.

The saved dumps preserve bytes 1 through 255 but replace the first byte with `0x17` and `0x57`, respectively. Reconstructing all 256 values restores the natural identity/permutation invariant in both sections independently. Their application role is not established, so this is supporting evidence rather than proof of a particular consumer or hardware codec rule.

## Reproduce and remaining unknowns

```sh
python3 open-firmware/tests/test_oracle.py -v
CFLAGS='-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer' python3 open-firmware/tests/test_oracle.py -v
```

Factory tests require the existing local fixture paths under `agent-tasks/work/unpack_original`; known-vector tests can run without those fixtures. The previous sequential-model comparison is performed if those audit artifacts are present. Evidence generation writes only to `open-firmware/evidence/decoder-oracle`.

The checks establish a reproducible software model and several concrete reasons to distrust the older saved decompressions. They do not settle initial dictionary semantics for every possible stream, verify every reconstructed firmware instruction/data table, prove all remaining bytes, or establish the hardware decoder's termination rules. Resolving the hardware question still needs a register-level specification, a verified silicon implementation, or a captured bounded input/output comparison from the device. No such experiment is part of these tests.

## Differential check against the new project Python codec

The newly implemented [`tools/m1fw/lzss.py`](../tools/m1fw/lzss.py) was checked independently against the C implementation. Evidence: [`python_c_factory.json`](../evidence/decoder-oracle/python_c_factory.json); reproducible script: [`python_c_crosscheck.py`](../evidence/decoder-oracle/python_c_crosscheck.py).

For each factory section, bounded compressed input came from its exact `.ROM.*` descriptor and expected output from `.text`/`.rodata`/`.data`. **Python and C factory outputs matched byte-for-byte**, and their consumed-byte, literal-count, reference-count and clipped-byte statistics also matched. The Python encoder's newly generated compressed stream was then decoded separately by C and Python. Both outputs equalled the decoded factory section; all generated compressed bytes were consumed, with no final clipping.

| Section | Python-encoded size | Original `.ROM.*` size | Padded slot size | Bytes remaining in slot | C/Python roundtrip |
|---|---:|---:|---:|---:|---|
| `.text` | 3,115,737 | 3,117,328 | 3,119,104 | 3,367 | exact |
| `.rodata` | 4,123,863 | 4,124,556 | 4,124,672 | 809 | exact |
| `.data` | 93,947 | 116,801 | 118,784 | 24,837 | exact |

All three encodings fit both the original compressed descriptor length and the larger padded slot. Size fit establishes only this numerical property. It does not establish hardware decoder compatibility, required padding/termination, correct image checksums, or flashability. The check created no firmware image and submitted nothing to the camera.

The Python codec source was hashed before and after the run and remained unchanged: SHA-256 `b93728cbf48ca21ef8b84fb0e66468979b9da6dad9ce02ca8747f4a0938f9096`. C source SHA-256 was `565179153dab1d171df8fae6f5032444d55b5beab54b69a18b850af26a3f46a4`. Encoder outputs need not reproduce vendor compressed bytes, and no such claim is made.

Reproduce from the repository root:

```sh
python3 open-firmware/evidence/decoder-oracle/python_c_crosscheck.py
```
