"""The freestanding object must build without hidden libc dependencies.

Controlled ARM execution is a separate explicit verifier because macOS JIT may
require an unsandboxed process. Never silently treat an unavailable emulator as
a passed runtime test.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from build_boot_component import build


@unittest.skipUnless(shutil.which('arm-none-eabi-gcc'), 'ARM cross compiler unavailable')
class ComponentBuildTests(unittest.TestCase):
    def test_real_object_keeps_exact_required_platform_dependencies(self):
        with tempfile.TemporaryDirectory(prefix='m1-component-') as temporary:
            output = Path(temporary) / 'build'
            report = build(output)
            self.assertEqual(report['undefined_symbols'], ['m1_kernel_entry'])
            self.assertIn('m1_reset', report['symbols'])
            for symbol in ['m1_dispatch', 'm1_dispatch_start', 'm1_dispatch_idle',
                           'm1_dispatch_current', 'm1_dispatch_next', 'm1_irq_entry',
                           'm1_irq_wrapper', 'm1_irq_bind', 'm1_irq_depth']:
                self.assertIn(symbol, report['symbols'])
            # Adding writable scheduler globals must not turn executable pages
            # into RWX segments in the linked verification fixture.
            headers = subprocess.check_output(
                ['arm-none-eabi-readelf', '-l', str(output / 'emulator-fixture.elf')],
                text=True)
            load_rows = [line for line in headers.splitlines()
                         if line.lstrip().startswith('LOAD')]
            self.assertEqual(len(load_rows), 2)
            self.assertTrue(any('R E' in line for line in load_rows))
            self.assertTrue(any('RW ' in line for line in load_rows))
            self.assertFalse(any('RWE' in line for line in load_rows))
            self.assertTrue((output / 'm1-boot-component.o').exists())
            with self.assertRaises(FileExistsError):
                build(output)


if __name__ == '__main__':
    unittest.main()
