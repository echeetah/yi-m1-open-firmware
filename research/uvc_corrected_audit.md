# UVC on corrected factory bytes — 17 October 2026

## Result

**A substantial USB Video Class implementation is present: native mode routing, a descriptor builder, class request dispatch, and a concrete MJPEG frame descriptor. A working webcam, an accessible stock remote command enabling it, and the previously claimed liveview-to-UVC packetizer remain unproved.** One important earlier claim is contradicted: the special `0x3EAF24` target-4 path through `0x30C580` belongs to the mode-4 transport context, rather than establishing the UVC mode-8 video path.

The useful reconstruction target is currently a **320×240 MJPEG, approximately 30 fps, bulk endpoint 0x81** configuration, as advertised by one factory template. This does not establish that frames are produced, that those are the only formats attainable through runtime changes, or that a host can negotiate the stream successfully.

All inspection was offline. No camera/network requests, configuration edits, firmware patches or device writes were made.

## Artifacts and reproducibility

Only exact-length sequential-model files in `open-firmware/derived/factory-sequential` were used:

| Section | Size | SHA-256 |
|---|---:|---|
| `.text` | 4,445,304 | `d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65` |
| `.rodata` | 5,703,196 | `128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea` |
| `.data` | 339,536 | `0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4` |

These have independent software-model crosschecks, not hardware readback provenance. Native addresses are `.text + 0x2000`, `.rodata + 0x43F800`, `.data + 0xC09B0000`.

```sh
python3 open-firmware/tools/trace_uvc.py > open-firmware/evidence/uvc/summary.json
```

Outputs: [`trace.json`](../evidence/uvc/trace.json), [`disassembly.txt`](../evidence/uvc/disassembly.txt), [`descriptors.json`](../evidence/uvc/descriptors.json), and [`uvc_config_templates.bin`](../evidence/uvc/uvc_config_templates.bin). The last is a concatenation of static templates in builder order, **not** an observed USB descriptor response. Capstone was used locally; the shared REA session was not touched.

Reference searches are bounded to aligned ARM branch encodings, aligned 32-bit pointers and recognized PC-relative literal loads in these sections. They can miss computed or indirect references, Thumb code, aliases, code outside the mapped sections, and writes via copied structures. Raw disassembly windows contain constant pools and jump tables, so not every decoded word is executable code.

## 1. Application routing and backend mode are distinct numbers

`0xB1930` reads the preference/state byte at `0xC140116C + 0x0C = 0xC1401178`:

| Application state byte | Entry path | Backend mode passed to `0xB4CF0` |
|---:|---|---:|
| 0 | `0xB194C -> 0xB19A8` | 4 |
| 1 | `0xB1950 -> 0xB197C` | 5 |
| 3 | `0xB1958` falls through to `0xB195C` | 8 |
| Other | `0xB19D0` and selection/event handling | no immediate mode-8 activation shown |

Mode 8 is not inferred solely from a constant: the backend `0x2FDF80` explicitly compares its mode with 4, 5 and 8; its mode-8 branch at `0x2FDFEC` emits native configuration messages through `0x3EAF6C`. In the registration routine `0x2FE034`, mode 8 selects class callback `0x30B958` (`0x2FE098`), while 4 selects `0x30F9A4` and 5 selects `0x3047FC`.

`0xB4CF0` ultimately calls `0x2FE100` with the selected backend mode. `0x2FE118` stores that mode at `0xC1461854`; `0x2FDF70 -> 0xF10C` reads it. This establishes a concrete distinction between application state **3**, backend USB mode **8**, and the other numeric values used by message APIs. Reusing the numbers interchangeably caused incorrect earlier interpretations.

The bounded branch scan finds one direct caller of `0xB1930`, at `0xB1C7C`, inside `0xB1C28`. Before this call, `0xB1C28` invokes other state/preparation routines and can exit or skip routing. Consequently a branch target alone does not establish unconditional power-on enumeration.

### Headless patch interpretation

The old proposed patch at `0xB194C` (`15 00 00 3a -> 02 00 00 ea`) correctly changes the branch to unconditional `b #0xB195C`. It bypasses routing regardless of the state byte, but it does **not** change the live `r0` containing that original state. Later `0xB1968` calls `0xB183C(r0,0)`, whose state-1 branch does different preparation from the state-3 branch. States 0 and 3 eventually set the same flag through helper `0x10CB98`; this is not proof of a crash.

The second patch at `0xB1A44` forces one restore site to load state 3. Other observed writers restore state 0/1 from preference memory. Therefore the two instruction edits are plausible activation candidates, not a proved complete boot lifecycle or a demonstrated working webcam. Their impact must be measured after state initialization, VBUS connection and host negotiation.

## 2. Stock preference and selection paths expose 0/1, not the transient UVC request

Several directly traced writers restore `0xC1401178` from `0xC14038E4 + 0x1CC`, including `0xB0B18..0xB0B1C`, `0x195AC..0x195B4`, `0x8DAB4..0x8DAC0` and `0x8E880..0x8E888`.

The initialization path at `0xB0B00` loads that persisted byte, calls validator `0xB4DDC`, and resets it to 0 if invalid. That validator contains:

```arm
000b4ddc cmp   r0, #0
000b4de0 cmpne r0, #1
000b4de4 mov   pc, lr
```

Its callers use the returned flags: only 0 or 1 are accepted there. Setting the persistent byte to 3 alone is therefore not a demonstrated persistent stock UVC option. The byte at `0xC14C8E00` is separately saved from the active state at `0xB1650..0xB1658` and restored at `0xB1A44..0xB1A4C`; it should not be conflated with the persisted preference field.

The selection loop `0xC1938..0xC1A08` contains two activation branches: one writes application state 0 and selects backend 4 (`0xC19B8`, `0xC19CC`); the other writes application state 1 and selects backend 5 (`0xC19EC`, `0xC19F8`). No mode-8 branch appears in that traced selection loop. This supports the MSC/PTP interpretation of that UI path; it is not a whole-firmware proof that no hidden menu exists.

## 3. A genuine internal, unpatched UVC request exists, with a different ABI than claimed

The strongest unpatched positive path is `0x3FD764 -> queued callback 0x3FD778`:

1. Wrapper `0x3FD764` takes a pointer in **r0**, moves it to r1, loads worker address `0x3FD778` into r0, sets copied argument size 8, and branches to `0x26E74`.
2. `0x26E74 -> 0x26C94` constructs a queue message containing the worker address and copies the requested eight bytes using `0x18DBB0`. Thus the observed stack request is copied before its caller returns; it is not an arbitrary long-lived reference to the caller's stack.
3. Worker `0x3FD778` saves the request pointer in r4. Helper `0x3FD820` reads the selector from **`[r4 + 4]`**, not from bare incoming r1.
4. Selector 2 reaches `0x3FD7C4..0x3FD7C8`: writes application state **3** to `0xC1401178`. It sets `0xC14038E4+0x1D0` to `0xFFFFFFFF`, updates another selection cache through `0xB3F04(1,4)`, and invokes `0xB1C28` at `0x3FD7E8`.
5. This reaches the native mode-8 route if the intervening state/preparation gates succeed.

Observed request layout:

```c
/* Reverse-engineered internal message shape, not a callable stock HTTP API. */
struct usb_selection_request {
    uint32_t completion_callback; /* offset 0, used by completion machinery */
    uint32_t selector;            /* offset 4: 0, 1, 2 handled by worker */
};
```

The bounded direct caller scan finds `0x150A98` and `0x150B04`, in the BLE/session-control area. **Both construct `{callback=0x150A64, selector=0}` on the stack and pass `r0=sp`.** The earlier statement that they “pass r0=0” is inaccurate: the **selector field** is zero, while r0 is a nonzero pointer. Calling `0x3FD778` as an ordinary `function(r0, r1=2)` is not the recovered ABI.

No aligned pointer to `0x3FD764` was found in the three mapped sections; the only aligned pointer to worker `0x3FD778` is its wrapper's literal. These are limited search results, not proof against every dynamic or computed carrier.

**Practical answer about enabling without a patch:** the native internal operation is present and does not inherently require changing its instructions. An internal caller able to submit selector 2 could request UVC. This pass did **not** establish a stock HTTP command, BLE characteristic value, SDK-file command, or ordinary menu action that submits selector 2. The two identified BLE-area callers submit selector 0. An SDK or HTTP activation claim therefore still needs a concrete carrier-to-worker trace, not just an internal address. No remote or service-command experiment was attempted.

## 4. Descriptor and control-plane contract that can be reused

`0x30BC14` is a **configuration descriptor builder**, not itself the webcam initialization loop. Its helper `0x30BE48` saves the destination from r0 and output-size pointer from r1; r2 is the descriptor/speed selector. It copies individual static templates, computes their aggregate lengths, writes the output size through the saved pointer, and adjusts endpoint packet size. The direct observed caller is `0x2FEEC0`, inside USB descriptor construction `0x2FEE38`.

| Property | Corrected template / code evidence |
|---|---|
| USB class | Device class `0xEF`, subclass 2, protocol 1; IAD for two video interfaces |
| IDs | VID `0x296B`, PID `0xFFFE`; device revision template `0x0100` |
| USB version field | `bcdUSB=0x0200`; this field alone does not prove a live high-speed link |
| UVC version | `bcdUVC=0x0110` in VC header |
| Configuration size | 156 bytes after concatenating copied templates |
| VideoControl | Interface 0, class `0x0E`, subclass 1; camera input terminal and USB streaming output terminal |
| VideoStreaming | Interface 1, alternate 0, class `0x0E`, subclass 2 |
| Format | One MJPEG format and one frame descriptor in this template |
| Dimensions | **320×240**, frame descriptor at VMA `0x85D94C` |
| Bitrate fields | 3,686,400 minimum / 7,372,800 maximum bits/s |
| Maximum frame buffer field | 30,720 bytes |
| Default frame interval | 333,333 × 100 ns, approximately 30 fps |
| Interval declaration | Continuous interval type 0, minimum=maximum=333,333, step 0 |
| Video endpoint | `0x81`, transfer type Bulk, static max packet 512 |
| Interrupt endpoint | `0x83`, Interrupt, static max packet 64 |
| Runtime packet size | Builder `0x30BD50..0x30BD8C` selects 64 or 512 based on a native query and descriptor selector; static 512 is not a universal runtime value |

Descriptor interpretation was crosschecked against the primary [Linux UVC descriptor structures](https://github.com/torvalds/linux/blob/master/include/uapi/linux/usb/video.h); the [USB-IF document library](https://usb.org/documents?items_per_page=50&order=name_1&page=2&search=&sort=asc) supplies the UVC 1.1 specification set. The JSON retains all source bytes so field offsets can be rechecked without trusting these labels.

The class callback `0x30B958` distinguishes SET_CUR request 1 from requests `0x81..0x87` and calls dispatcher `0x30B848`. That dispatcher extracts the interface/entity fields from setup `wIndex`; interface 1 reaches VideoStreaming handlers. `0x30B17C` extracts the control selector from `wValue` and has dedicated cases for selectors 1, 2 and 6, consistent with Probe, Commit and Stream Error Code. This is meaningful implemented control-plane code, beyond a set of unused descriptor strings. Complete request validation, successful negotiation and host behavior have not been exercised.

## 5. Earlier “verified liveview packetizer” conflates transport modes

The previous `agent-tasks/work/track5_usb_analysis.md` identifies `0x3EAF24` as a liveview dispatcher, labels its selector 4 branch as UVC, and labels `0x30C580` a UVC frame transmitter. The corrected evidence does not support that labeling:

```arm
003eaf48 cmp r0, #4
003eaf4c bne #0x3eaf60
003eaf50 mov r1, r2
003eaf54 mov r0, r3
003eaf58 bl  #0x30c580
```

Other concrete callers establish the associated mode:

```arm
0030fe90 bl    #0x2fdf70  ; reads backend USB mode at C1461854
0030fe94 cmp   r0, #4
0030fe98 moveq r0, sp
0030fe9c moveq r1, #1
0030fea0 bleq  #0x30c580
```

`0x310080..0x31008C` and `0x310AE4..0x310AF0` similarly gate this function on backend mode 4. The routine uses state at `0xC14C6144` and transfer context at `0xC1462B20`/`0xC1462B4C`. A nearby initializer using those same contexts, `0x30BE54`, parses a transfer signature and compares it against **`0x43425355` (`USBC`, USB Mass Storage Bulk-Only CBW)** at `0x30BEC0..0x30BEC8`. These positive links make the mass-storage transport interpretation substantially better supported than “UVC frame transmitter”. They do not prove every caller or subroutine serves only one purpose.

For selector **8**, `0x3EAF24` takes its other branch, `0x3EAF60 -> 0x42C728`. That routine validates a family of mode values and routes to generic USB transmit routines, including `0x2EC158` for the ordinary selector-high-byte zero case. It does not take the selector-4 special path.

Likewise, the 12-byte offset at `0x3051C4` is insufficient to identify a UVC payload header. The traced region copies data after a 12-byte prefix and chunks transfers; this pass found no proof there of the claimed UVC FID/EOF/PTS/SCR header construction. **A buffer offset matching one possible header length is not a recovered wire protocol.** No claim is made here that the actual UVC packetizer is absent elsewhere.

This correction removes the evidence for previously asserted “<35 ms latency”, guaranteed loss-free frames and fully functional host webcam support. Those require stream captures and negotiated endpoint behavior. They cannot be deduced from Bulk endpoint attributes or from this misidentified function chain.

## 6. Concrete contract for a future open-source USB implementation

The evidence now supports separating these responsibilities:

1. **Policy/state transition:** distinguish persisted preference 0/1, transient application state 3, internal selector 2 and backend mode 8. Preserve cancellation, state restoration and VBUS prerequisites; do not implement a raw numeric alias for all four namespaces.
2. **Descriptor construction:** reconstruct the 156-byte VC/VS tree and one MJPEG 320×240 frame definition using documented standard structures. Handle current-speed versus other-speed max-packet values. Reuse observed facts rather than copying vendor executable code into an open-source driver.
3. **Control endpoint:** implement and verify UVC Probe/Commit and error handling against the specification; the recovered handlers provide entry points and selectors, but their full state-machine contract needs continued tracing.
4. **Transfer layer:** recover endpoint-1 Bulk IN and endpoint-3 Interrupt IN setup, DMA/cache ownership, queue completion, cancellation and reconnect. Generic send path `0x42C728 -> 0x2EC158` is a candidate transport boundary, not a ready UVC producer API.
5. **Media producer:** identify who selects mode 8 for actual image buffers, how sensor/ISP/JPEG state is prepared, and where UVC FID/EOF/timestamps are built. This remains the central missing link for claiming a usable webcam.
6. **Runtime acceptance:** capture descriptor enumeration, successful Probe/Commit, first valid MJPEG frame, sustained frames, stop/reconnect and power-cycle behavior on a controlled device. None of these criteria is marked achieved by static analysis.

The first three items provide a substantive and reproducible starting specification. The fourth is partly mapped; the fifth and sixth are unresolved. This is real progress toward a replacement USB subsystem, with a narrower and more defensible scope than “webcam already proved functional”.
