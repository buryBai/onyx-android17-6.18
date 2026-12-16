#!/usr/bin/env python3
"""Build the pinned Onyx 6.18.66 X-MiPort 36 FS19xx and dynamic readahead compile candidate."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from apply_cmillet import apply_cmillet, verify_cmillet_config
from apply_cirrus_cs_dsp import apply_cirrus, verify_cirrus
from apply_bootinfo import apply_bootinfo, verify_bootinfo
from apply_millet_status import apply_millet_status
from apply_cpq_compat import apply_cpq_compat, verify_cpq_compat
from apply_cs35l43 import apply_cirrus as apply_codec, verify_cirrus as verify_codec
from apply_dump_binder import apply_dump_binder, verify_dump_binder
from apply_fs19xx import apply_fs19xx, verify_fs19xx
from apply_dynamic_readahead import apply_dynamic_readahead, verify_dynamic_readahead

PIN = '563effbcf53c0eaef331fdcbb8779b212f535b60'
PATCH = Path(__file__).with_name('onyx-618-hyperos-tls.patch')
PATCH_HASH = 'c3bf10229451cd7015029808d2f4d4981d6fa11ed073fc251802f5ce474b1ea5'
COMMON_FILE = 'bazel/modules_private.bzl'
REPLAY_NAME = 'patches/hyperos-tls-6.18.patch'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(source, *args, **kwargs):
    return subprocess.run(['git', '-C', str(source), *args], check=True, **kwargs)


def apply_overlay(source):
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_HASH:
        raise ValueError('TLS overlay digest mismatch')
    common = source / 'common' / COMMON_FILE
    inventory = source / 'port/common-source-hashes.json'
    manifest = source / 'port/features/manifest.json'
    replay_path = manifest.parent / REPLAY_NAME
    if replay_path.exists() or replay_path.is_symlink():
        raise ValueError('TLS replay patch path already exists')
    inventory_bytes = inventory.read_bytes()
    entry = json.loads(inventory_bytes)[COMMON_FILE]
    original = common.read_bytes()
    if entry != {'sha256': digest(original), 'executable': False}:
        raise ValueError('Common snapshot inventory differs from pinned source')
    common_diff, remainder = patch.split(b'diff --git a/port/build.py ', 1)
    if not remainder or not common_diff.startswith(b'diff --git a/common/'):
        raise ValueError('Unexpected TLS overlay patch layout')
    # The checked-in Common tree and the independently synced ACK tree both
    # need this change. Upstream replays the second patch inside Common itself.
    replay = common_diff.replace(b'a/common/', b'a/').replace(b'b/common/', b'b/')
    git(source, 'apply', '--check', '--whitespace=error-all', '-', input=patch)
    git(source, 'apply', '--whitespace=error-all', '-', input=patch)
    updated = digest(common.read_bytes())
    old_hash = entry['sha256'].encode()
    if inventory_bytes.count(old_hash) != 1 or updated.encode() == old_hash:
        raise ValueError('Common snapshot digest could not be updated unambiguously')
    inventory.write_bytes(inventory_bytes.replace(old_hash, updated.encode(), 1))
    selections = json.loads(manifest.read_bytes())
    selections['patch_series'].append({'path': REPLAY_NAME, 'sha256': digest(replay)})
    replay_path.parent.mkdir(parents=True, exist_ok=True)
    replay_path.write_bytes(replay)
    manifest.write_bytes((json.dumps(selections, indent=2, ensure_ascii=True) + '\n').encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='dedicated, clean checkout of the pinned upstream commit')
    parser.add_argument('--workspace', type=Path, help='outside the source checkout, enables the upstream build')
    parser.add_argument('--output', type=Path, help='separate ROM integration output directory')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--memory-mb', type=int, default=20000)
    args = parser.parse_args()
    if bool(args.workspace) != bool(args.output):
        parser.error('--workspace and --output must be supplied together')
    if args.jobs < 1 or args.memory_mb < 1024:
        parser.error('Invalid build resource limits')
    if args.workspace and sys.platform != 'linux':
        parser.error('The upstream Kleaf build requires Linux')
    source = args.source.resolve()
    root = Path(git(source, 'rev-parse', '--show-toplevel', capture_output=True, text=True).stdout.strip())
    revision = git(source, 'rev-parse', 'HEAD', capture_output=True, text=True).stdout.strip()
    if root.resolve() != source or revision != PIN:
        parser.error('Use the dedicated checkout at ' + PIN)
    if git(source, 'status', '--porcelain', '--untracked-files=all', capture_output=True).stdout:
        parser.error('Use a clean dedicated source checkout')
    apply_overlay(source)
    apply_cmillet(source, 'b45e80f38be9ede428893f8813fbd3afdddedd69b72a2bf8e9bb18432aa82b8e')
    apply_cirrus(source, 'a2e0d35c5873be4af13b48736b382b3cc8ae7765c3976fce5b4fd91f161e72ae')
    apply_bootinfo(source, '4111f5238a2cef6db0317c7fdefaa68fa2703201d81d84122cfe03f2c5814e4b')
    apply_millet_status(source, '87e6249314dc14707ccfa5eb466a861f0ee3ef6674e5ed11aeab96d5799edc22')
    apply_cpq_compat(source, 'd10fa5aaca3947eb185e3b9d9450964ed077c3811545d55f090e89fec3bf6def')
    apply_codec(source, '7c54afdf53055e101ec4ff79e4fb2ca79e0a9f3b063dab80ca331b2d184aae02')
    apply_dump_binder(source, '134b15065a35de9d0609136ca7d2e5542e2bef41e652f3b118f3e4cf31b8b41d')
    apply_fs19xx(source, '6c95054f24236294fb3fe978eca6f741107b0145cedcf188327f63960522c4a5')
    apply_dynamic_readahead(source, '14d57ca5240f8c208c6ccc07197f508b378a6a1bcd539be1f213a806bb640d17')
    print('Applied X-MiPort 36 source overlays through dynamic readahead.', flush=True)
    if args.workspace:
        subprocess.run([sys.executable, str(source / 'port/rom/build.py'), '--source', str(source),
                        '--workspace', str(args.workspace.resolve()), '--output', str(args.output.resolve()),
                        '--variant', 'balanced', '--jobs', str(args.jobs),
                        '--memory-mb', str(args.memory_mb)], check=True)
        output = args.output.resolve()
        verify_cmillet_config(output)
        verify_cirrus(output)
        verify_bootinfo(output)
        verify_cpq_compat(output)
        verify_codec(output)
        verify_dump_binder(source, output)
        verify_fs19xx(source, output)
        verify_dynamic_readahead(source, output)
        receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
        module = output / 'tls.ko'
        if ('CONFIG_TLS=m' not in (output / '.config').read_text().splitlines()
                or 'tls.ko' not in (output / 'system_dlkm.modules').read_text().splitlines()
                or receipt['sha256'].get('tls.ko') != digest(module.read_bytes())):
            raise ValueError('ROM integration output does not contain verified system_dlkm TLS')


if __name__ == '__main__':
    main()
