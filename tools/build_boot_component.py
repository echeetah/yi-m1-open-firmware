#!/usr/bin/env python3
"""Build the open ARM startup object and a separately labelled emulator fixture.

No firmware input, camera access, or deployable update is involved. The real
component retains its platform/kernel dependencies as undefined symbols.
"""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
from arm_elf import segments

BASE = Path(__file__).resolve().parents[1]


def build(output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f'output already exists: {output}')
    for tool in ['arm-none-eabi-gcc', 'arm-none-eabi-ld', 'arm-none-eabi-objcopy', 'arm-none-eabi-nm']:
        if not shutil.which(tool):
            raise RuntimeError(f'required existing tool unavailable: {tool}')
    output.mkdir(parents=True)
    flags = ['-march=armv5te', '-marm', '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
             '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
             '-Wa,--noexecstack', '-Os', '-Wall', '-Wextra', '-Werror', '-I', str(BASE / 'firmware/include')]
    commands = []

    def run(command):
        commands.append(command)
        completed = subprocess.run(command, capture_output=True, text=True)
        if completed.returncode:
            raise RuntimeError(f'{command[0]} failed: {completed.stderr}')
        return completed.stdout

    objects = []
    for name in ['reset.S', 'boot_memory.c', 'boot_stage.c', 'platform_cp15.S', 'task_context.c', 'ready_queue.c', 'dispatch.S', 'dispatch_state.c', 'irq.S', 'irq_state.c', 'heap.c', 'task_core.c', 'task_runtime.c', 'task_runtime.S', 'timer.c', 'ipc.c', 'ipc_runtime.c']:
        obj = output / (name.replace('.', '_') + '.o')
        run(['arm-none-eabi-gcc', *flags, '-c', str(BASE / 'firmware/src' / name), '-o', str(obj)])
        objects.append(str(obj))
    run(['arm-none-eabi-ld', '-r', '--fatal-warnings', *objects, '-o', str(output / 'm1-boot-component.o')])
    unresolved = run(['arm-none-eabi-nm', '-u', str(output / 'm1-boot-component.o')])
    expected = {'m1_kernel_entry'}
    if {line.split()[-1] for line in unresolved.splitlines()} != expected:
        raise RuntimeError(f'unexpected dependencies: {unresolved}')
    hook = output / 'test-hooks.o'
    run(['arm-none-eabi-gcc', *flags, '-c', str(BASE / 'tests/firmware_hooks.S'), '-o', str(hook)])
    run(['arm-none-eabi-ld', '--fatal-warnings', '-T', str(BASE / 'tests/firmware_harness.ld'),
         *objects, str(hook), '-o', str(output / 'emulator-fixture.elf')])
    run(['arm-none-eabi-objcopy', '-O', 'binary', str(output / 'emulator-fixture.elf'),
         str(output / 'emulator-fixture.raw')])
    symbols = {}
    for line in run(['arm-none-eabi-nm', '--defined-only', str(output / 'emulator-fixture.elf')]).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    report = {'status': 'relocatable_component_with_required_unimplemented_dependencies',
              'undefined_symbols': sorted(expected), 'test_fixture_is_platform_simulation': True,
              'compiler': run(['arm-none-eabi-gcc', '--version']).splitlines()[0],
              'commands': commands, 'symbols': symbols, 'files': [], 'sources': [],
              'load_segments':segments((output/'emulator-fixture.elf').read_bytes())}
    source_paths = sorted((BASE / 'firmware').rglob('*')) + [BASE / 'tests/firmware_hooks.S', BASE / 'tests/firmware_harness.ld', Path(__file__).resolve(),BASE/'tools/arm_elf.py']
    for path in source_paths:
        if path.is_file():
            report['sources'].append({'path': str(path.relative_to(BASE)),
                                      'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    for path in sorted(output.iterdir()):
        data = path.read_bytes()
        report['files'].append({'name': path.name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    (output / 'build.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.output.resolve()), indent=2))
