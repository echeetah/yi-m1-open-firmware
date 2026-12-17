"""Own C components: byte contract and independent queue oracle, no camera I/O."""
from pathlib import Path
import json
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [ROOT / 'firmware/src/task_context.c', ROOT / 'firmware/src/ready_queue.c']

class KernelComponentsTests(unittest.TestCase):
    def test_host_byte_contract_and_queue_oracle(self):
        compiler = shutil.which('cc')
        self.assertIsNotNone(compiler, 'host C compiler required')
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / 'kernel-components'
            subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                            '-I', str(ROOT / 'firmware/include'), *map(str, SOURCES),
                            str(ROOT / 'tests/kernel_components_host.c'), '-o', str(executable)], check=True)
            result = json.loads(subprocess.check_output([str(executable)], text=True))
        self.assertEqual(result['known_word_mask'], 0x51003)
        self.assertEqual(result['random_steps'], 20000)
        self.assertGreater(result['checks'], 120000)
        for frame in result['frames']:
            before = bytearray((i * 37 + 11) & 255 for i in range(76))
            for index, value in {0: frame['arg'], 1: frame['exinf'], 12: 0,
                                 16: 0x33 if frame['entry'] & 1 else 0x13,
                                 18: frame['entry'] & ~1}.items():
                struct.pack_into('<I', before, index * 4, value)
            self.assertEqual(bytes.fromhex(frame['bytes']), before)

    def test_armv5te_freestanding_without_external_symbols(self):
        compiler = shutil.which('arm-none-eabi-gcc')
        nm = shutil.which('arm-none-eabi-nm')
        if not compiler or not nm:
            self.skipTest('ARM cross compiler and nm unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            for source in SOURCES:
                obj = Path(tmp) / (source.stem + '.o')
                subprocess.run([compiler, '-march=armv5te', '-marm', '-std=c11', '-ffreestanding',
                                '-fno-builtin', '-Os', '-Wall', '-Wextra', '-Werror',
                                '-I', str(ROOT / 'firmware/include'), '-c', str(source), '-o', str(obj)], check=True)
                self.assertEqual(subprocess.check_output([nm, '-u', str(obj)], text=True).strip(), '')

if __name__ == '__main__':
    unittest.main()
