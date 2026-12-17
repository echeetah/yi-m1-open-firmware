"""Bounded sequential LZSS model; hardware equivalence is not established.

4096 zero-initialized bytes, initial write index 0xfee, LSB-first flags,
12-bit reference index and lengths 3..18. References read and write one byte
at a time, including overlap and ring wrap. Output length is always explicit.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass


class DecodeError(ValueError):
    """Input cannot produce the requested length under this model."""


@dataclass(frozen=True)
class Decoded:
    data: bytes
    consumed: int
    literal_count: int
    reference_count: int
    clipped_final_token: int


def decode(source: bytes, expected_length: int, *, reject_clipped: bool = False,
           max_output: int = 256 * 1024 * 1024) -> Decoded:
    """Decode to an exact output bound, reporting unused final match bytes.

    There is no guessed terminator and no inherent integrity check. Trailing
    source bytes are not consumed once the output bound is reached. A final
    reference crossing the bound is clipped and explicitly reported; callers
    can reject it. Hardware clipping behavior has not been measured.
    """
    if not isinstance(source, bytes):
        raise TypeError("source must be bytes")
    if not isinstance(expected_length, int) or not 0 <= expected_length <= max_output:
        raise ValueError("expected_length must be a nonnegative bounded integer")
    ring = bytearray(4096)
    output = bytearray(expected_length)
    cursor, produced, write = 0, 0, 0xfee
    literals = references = clipped = 0
    while produced < expected_length:
        if cursor == len(source):
            raise DecodeError(f"truncated flag at input {cursor}, output {produced}")
        flags = source[cursor]
        cursor += 1
        for bit in range(8):
            if produced == expected_length:
                break
            if flags & (1 << bit):
                if cursor == len(source):
                    raise DecodeError(f"truncated literal at input {cursor}, output {produced}")
                value = source[cursor]
                cursor += 1
                output[produced] = ring[write] = value
                produced += 1
                write = (write + 1) & 4095
                literals += 1
            else:
                if len(source) - cursor < 2:
                    raise DecodeError(f"truncated reference at input {cursor}, output {produced}")
                low, high = source[cursor:cursor + 2]
                cursor += 2
                read = low | ((high & 0xf0) << 4)
                count = (high & 15) + 3
                accepted = min(count, expected_length - produced)
                clipped = count - accepted
                if clipped and reject_clipped:
                    raise DecodeError(f"final reference crosses output bound by {clipped} bytes")
                for _ in range(accepted):
                    value = ring[read]
                    output[produced] = ring[write] = value
                    produced += 1
                    read = (read + 1) & 4095
                    write = (write + 1) & 4095
                references += 1
    return Decoded(bytes(output), cursor, literals, references, clipped)


def encode(source: bytes, *, candidate_limit: int = 128) -> bytes:
    """Produce deterministic tokens that round-trip under the sequential model.

    Matches use a bounded window of already emitted positions. Comparison with
    the known input also validates the periodicity needed for overlapping
    references. Initial dictionary zeros are unused. This may produce larger
    output than vendor compression. This function does not build flash images.
    """
    if not isinstance(source, bytes):
        raise TypeError("source must be bytes")
    if candidate_limit < 1:
        raise ValueError("candidate_limit must be positive")
    chains: dict[bytes, deque[int]] = {}
    history: deque[tuple[int, bytes]] = deque()
    result = bytearray()
    pos = 0
    while pos < len(source):
        flag_at = len(result)
        result.append(0)
        for bit in range(8):
            if pos == len(source):
                break
            while history and history[0][0] < pos - 4096:
                _, old_key = history.popleft()
                chain = chains[old_key]
                chain.popleft()
                if not chain:
                    del chains[old_key]
            key = source[pos:pos + 3]
            best_length, best_position = 0, 0
            maximum = min(18, len(source) - pos)
            if maximum >= 3:
                for checked, candidate in enumerate(reversed(chains.get(key, ()))):
                    if checked >= candidate_limit:
                        break
                    length = 3
                    while length < maximum and source[candidate + length] == source[pos + length]:
                        length += 1
                    if length > best_length:
                        best_length, best_position = length, candidate
                        if length == maximum:
                            break
            if best_length >= 3:
                index = (0xfee + best_position) & 4095
                result.extend((index & 255, ((index >> 4) & 0xf0) | (best_length - 3)))
                count = best_length
            else:
                result[flag_at] |= 1 << bit
                result.append(source[pos])
                count = 1
            for inserted in range(pos, pos + count):
                if inserted + 3 <= len(source):
                    inserted_key = source[inserted:inserted + 3]
                    chains.setdefault(inserted_key, deque()).append(inserted)
                    history.append((inserted, inserted_key))
            pos += count
    return bytes(result)
