"""Build the reviewed Onyx stack with MSC06A and the Xiaomi hangdetect module."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

from apply_msc06a import apply_msc06a, verify_msc06a
from apply_hangdetect import apply_hangdetect, verify_hangdetect

BASE = Path(__file__).with_name('build-onyx-618-xmiport36-readahead.py')
PATCH = BASE.with_name('onyx-618-xmiport36-millet-freezer.patch')
TARGET = 'kernel/cgroup/legacy_freezer.c'
REPLAY = 'patches/hyperos-xmiport36-millet-freezer.patch'
POST = 'c26b38e6e19187f776a7d65e0ac7c8a13d8fe55ec40d1d3f08ed7b832df497f3'


def checked(path, expected):
    data = path.read_bytes()
    if path.is_symlink() or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'Unexpected input: {path}')
    return data


def stage(source):
    patch = checked(PATCH, '2a2349c9ccfe186c781d4bcd298fe1aebf368e724443fc8b1f07a6ee31528772')
    target = source / 'common' / TARGET
    inventory = source / 'port/common-source-hashes.json'
    manifest = source / 'port/features/manifest.json'
    replay = manifest.parent / REPLAY
    hashes = json.loads(checked(inventory, '3e542153203b344d4a5db1a2e537d70685925272092d91489ee84001a51e620c'))
    features = json.loads(checked(manifest, '85045b1ba71ff23201cc4b3851b4d02f268d8f476cab9d380a8e24b1842c625c'))
    checked(target, hashes[TARGET]['sha256'])
    if replay.exists() or replay.is_symlink():
        raise ValueError('Freezer patch already staged')
    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=common', '--whitespace=error-all']
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    checked(target, POST)
    hashes[TARGET]['sha256'] = POST
    features['patch_series'].append({'path': REPLAY, 'sha256': hashlib.sha256(patch).hexdigest()})
    replay.write_bytes(patch)
    for path, data in ((inventory, hashes), (manifest, features)):
        path.write_bytes((json.dumps(data, indent=2) + '\n').encode())


def verify(output, raw):
    receipt = json.loads((raw / 'feature-fixes/receipt.json').read_bytes())
    config = set((output / '.config').read_text().splitlines())
    linked = {line.split()[-1].split('.')[0] for line in (output / 'System.map').read_text().splitlines() if line.strip()}
    if (receipt['patches'][-1] != Path(REPLAY).name or receipt['source_sha256'].get(TARGET) != POST
            or not {'CONFIG_CGROUP_FREEZER=y', 'CONFIG_MILLET=y'} <= config
            or 'onyx_millet_can_attach' not in linked):
        raise ValueError('Legacy freezer policy replay, config or linkage failed')
    print('Verified built-in Onyx legacy freezer attach policy.')


def stage_ci_cache_cleanup(source):
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or os.environ.get('RUNNER_OS') != 'Linux':
        return
    driver = source / 'port/rom/build.py'
    code = driver.read_text()
    marker = "        for command in commands[2:]:"
    if code.count(marker) != 1 or "str(workspace_root / 'kleaf-cache')" not in code:
        raise ValueError('Unexpected pinned ROM driver')
    cleanup = """
        cache = workspace_root / 'kleaf-cache'
        expected = Path(os.environ['RUNNER_TEMP']).resolve() / 'onyx-hyperos-work'
        if workspace_root != expected or cache.is_symlink() or not cache.is_dir():
            raise RuntimeError('Unexpected CI cache path')
        free = shutil.disk_usage(workspace_root).free
        shutil.rmtree(cache)
        available = shutil.disk_usage(workspace_root).free
        print(f'Kleaf cache released {available-free} bytes, {available} free', flush=True)
"""
    updated = code.replace(marker, cleanup + marker)
    compile(updated, str(driver), 'exec')
    driver.write_text(updated)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--memory-mb', type=int, default=12983)
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    checked(BASE, '24844863c47b8da2e8151bb827eeb3b294a7aee3a97af7a2ea0e86d25470905f')
    subprocess.run([sys.executable, str(BASE), str(source)], check=True)
    stage(source)
    apply_msc06a(source, '6b85da9febaabb17d54b8767a0029086729af10532b8f29d426f1a6a75c87717')
    apply_hangdetect(source)
    stage_ci_cache_cleanup(source)
    subprocess.run([sys.executable, str(source / 'port/rom/build.py'), '--source', str(source),
                    '--workspace', str(args.workspace.resolve()), '--output', str(output),
                    '--variant', 'balanced', '--jobs', str(args.jobs),
                    '--memory-mb', str(args.memory_mb)], check=True)
    base = runpy.run_path(str(BASE))
    for name in ('verify_cmillet_config', 'verify_cirrus', 'verify_bootinfo', 'verify_cpq_compat', 'verify_codec'):
        base[name](output)
    for name in ('verify_dump_binder', 'verify_fs19xx', 'verify_dynamic_readahead'):
        base[name](source, output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    checked(output / 'tls.ko', receipt['sha256']['tls.ko'])
    if ('CONFIG_TLS=m' not in (output / '.config').read_text().splitlines()
            or 'tls.ko' not in (output / 'system_dlkm.modules').read_text().splitlines()):
        raise ValueError('Missing TLS module or config')
    verify(output, Path(receipt['artifact']))
    verify_msc06a(source, output)
    verify_hangdetect(source, output)


if __name__ == '__main__':
    main()

