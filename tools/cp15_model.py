"""Explicit CP15 register-interface model for controlled startup comparison.

No hardware behavior is inferred from a passing model comparison. Cache actions
are retained as ordered commands, not simulated cache/bus/coherence behavior.
"""
from dataclasses import dataclass, field


def arm_lsl32(value: int, count: int) -> int:
    count &= 255
    return ((value << count) & 0xffffffff) if count < 32 else 0


def tcm_length(code: int) -> int:
    return (arm_lsl32(1, code - 3) << 12) & 0xffffffff


def tcm_transfer_length(code: int) -> int:
    # Both observed TCM routines execute a first 32-byte block before comparing.
    return max(32, tcm_length(code))


def condition_passed(condition: int, cpsr: int) -> bool:
    n, z, c, v = ((cpsr >> bit) & 1 for bit in (31, 30, 29, 28))
    predicates = [z, not z, c, not c, n, not n, v, not v,
                  c and not z, not c or z, n == v, n != v,
                  not z and n == v, z or n != v, True, False]
    return bool(predicates[condition])


def decode_transfer(word: int):
    """Decode an ARM MRC/MCR p15 encoding, retaining its predicate and register."""
    if word & 0x0f000010 != 0x0e000010 or (word >> 8) & 15 != 15:
        return None
    key = ((word >> 21) & 7, (word >> 16) & 15, word & 15, (word >> 5) & 7)
    return ('read' if word & (1 << 20) else 'write', key, (word >> 12) & 15, word >> 28)


@dataclass
class ShadowCP15:
    itcm_code: int
    dtcm_code: int
    cache_code: int
    initial_control: int
    events: list = field(default_factory=list)
    registers: dict = field(default_factory=dict)

    def __post_init__(self):
        if any(not 0 <= code <= 15 for code in (self.itcm_code, self.dtcm_code, self.cache_code)):
            raise ValueError('size codes must fit their four-bit fields')
        self.registers.update({(0, 1, 0, 0): self.initial_control & 0xffffffff,
                               (0, 0, 0, 2): (self.itcm_code << 6) | (self.dtcm_code << 18),
                               (0, 0, 0, 1): self.cache_code << 18})

    @property
    def control(self):
        return self.registers[(0, 1, 0, 0)]

    def read(self, key):
        if key not in self.registers:
            raise ValueError(f'unmodeled CP15 read: {key}')
        value = self.registers[key]
        self.events.append({'operation': 'read', 'key': list(key), 'value': value})
        return value

    def write(self, key, value):
        value &= 0xffffffff
        self.events.append({'operation': 'write', 'key': list(key), 'value': value})
        self.registers[key] = value
