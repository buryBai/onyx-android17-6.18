"""Apply cMillet to the pinned Onyx Common snapshot and register its ACK replay."""
import hashlib
import json
from pathlib import Path
import subprocess

PATCH = Path(__file__).with_name('onyx-618-cmillet.patch')
REPLAY = 'patches/hyperos-cmillet.patch'
CONFIG = {'CONFIG_ANDROID_BINDER_IPC': 'y', 'CONFIG_MILLET': 'y',
          'CONFIG_MILLET_NETLINK_PROTO': '31', 'CONFIG_MILLET_PKG_NETFILTER': 'y'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory_entry(file):
    return {'sha256': digest(file.read_bytes()), 'executable': False}


def apply_cmillet(source, expected_hash):
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('cMillet patch digest mismatch')
    common = source / 'common'
    index_path = source / 'port/common-source-hashes.json'
    manifest_path = source / 'port/features/manifest.json'
    replay_path = manifest_path.parent / REPLAY
    inventory = json.loads(index_path.read_bytes())
    manifest = json.loads(manifest_path.read_bytes())
    existing = ['drivers/Kconfig', 'drivers/Makefile']
    if any(inventory[name] != inventory_entry(common / name) for name in existing):
        raise ValueError('Onyx Common drivers differ from the pinned inventory')
    if (common / 'drivers/millet').exists() or replay_path.exists():
        raise ValueError('cMillet destination already exists')
    added = {'CONFIG_MILLET': 'y', 'CONFIG_MILLET_NETLINK_PROTO': '31',
             'CONFIG_MILLET_PKG_NETFILTER': 'y'}
    if added.keys() & manifest['configs'].keys():
        raise ValueError('cMillet configuration already exists')
    # The Common snapshot is a subdirectory of the outer Git repository.
    command = ['git', '-C', str(source), 'apply', '--directory=common', '--whitespace=error-all']
    subprocess.run(command + ['--check', '-'], input=patch, check=True)
    subprocess.run(command + ['-'], input=patch, check=True)
    names = existing + [p.relative_to(common).as_posix() for p in
                        sorted((common / 'drivers/millet').rglob('*')) if p.is_file()]
    if len(names) != 11:
        raise ValueError('Unexpected cMillet Common file count')
    for name in names:
        inventory[name] = inventory_entry(common / name)
    manifest['configs'].update(added)
    manifest['patch_series'].append({'path': REPLAY, 'sha256': expected_hash})
    replay_path.write_bytes(patch)
    index_path.write_bytes((json.dumps(inventory, indent=2, sort_keys=True) + '\n').encode())
    manifest_path.write_bytes((json.dumps(manifest, indent=2, ensure_ascii=True) + '\n').encode())
    print('Applied cMillet Common patch and registered the verified replay.', flush=True)


def verify_cmillet_config(output):
    config = set((output / '.config').read_text().splitlines())
    missing = [f'{name}={value}' for name, value in CONFIG.items() if f'{name}={value}' not in config]
    if missing:
        raise ValueError('Missing final cMillet config: ' + ', '.join(missing))
    print('Verified final C Binder, built-in cMillet, Netlink 31 and packet monitoring.', flush=True)
