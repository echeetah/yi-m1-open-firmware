"""Explicit shadow-model bounds and instruction interpretation tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from cp15_model import (ShadowCP15, arm_lsl32, condition_passed,
                        decode_transfer, tcm_length, tcm_transfer_length)


class CP15ModelTests(unittest.TestCase):
    def test_register_shift_edges_and_all_tcm_codes(self):
        for code in range(16):
            expected = 0 if code < 3 else 4096 << (code - 3)
            self.assertEqual(tcm_length(code), expected)
            self.assertEqual(tcm_transfer_length(code), max(32, expected))
        self.assertEqual(arm_lsl32(0x80000000, 1), 0)
        self.assertEqual(arm_lsl32(1, 32), 0)
        self.assertEqual(arm_lsl32(1, 256), 1)

    def test_observed_cp15_encodings_and_reject_other_instructions(self):
        self.assertEqual(decode_transfer(0xee100f50), ('read', (0, 0, 0, 2), 0, 14))
        self.assertEqual(decode_transfer(0xee091f31), ('write', (0, 9, 1, 1), 1, 14))
        self.assertEqual(decode_transfer(0xee072f5e), ('write', (0, 7, 14, 2), 2, 14))
        for word in [0xe3a00000, 0xeb000000, 0xee100a50]:
            self.assertIsNone(decode_transfer(word))

    def test_read_after_write_and_unmodeled_read_rejection(self):
        state = ShadowCP15(3, 5, 2, 0x78)
        self.assertEqual(state.read((0, 0, 0, 2)), (3 << 6) | (5 << 18))
        state.write((0, 1, 0, 0), 0x50078)
        self.assertEqual(state.read((0, 1, 0, 0)), 0x50078)
        self.assertEqual([event['operation'] for event in state.events], ['read', 'write', 'read'])
        with self.assertRaises(ValueError):
            state.read((0, 9, 8, 0))
        with self.assertRaises(ValueError):
            ShadowCP15(16, 0, 0, 0)

    def test_arm_conditions_complements(self):
        for flags in range(16):
            cpsr = flags << 28
            for condition in range(0, 14, 2):
                self.assertNotEqual(condition_passed(condition, cpsr), condition_passed(condition + 1, cpsr))
            self.assertTrue(condition_passed(14, cpsr))
            self.assertFalse(condition_passed(15, cpsr))


if __name__ == '__main__':
    unittest.main()
