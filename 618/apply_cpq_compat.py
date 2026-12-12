"""Stage the X-MiPort 36 CPQ compatibility patch on top of the TLS and cMillet build."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

PATCH = Path(__file__).with_name('onyx-618-xmiport36-cpq-compat.patch')
REPLAY = 'patches/hyperos-xmiport36-cpq-compat.patch'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def apply_cpq_compat(source, expected_hash):
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('X-MiPort 36 CPQ compatibility overlay digest mismatch')
    common = source / 'common'
    index = source / 'port/common-source-hashes.json'
    manifest_path = source / 'port/features/manifest.json'
    replay_path = manifest_path.parent / REPLAY
    inventory = json.loads(index.read_bytes())
    manifest = json.loads(manifest_path.read_bytes())
    names = [m.decode() for m in re.findall(rb'^\+\+\+ b/([a-zA-Z0-9_.,/\-]+)$', patch, re.M)]
    if not names or len(set(names)) != len(names) or replay_path.exists():
        raise ValueError('Unexpected X-MiPort 36 CPQ compatibility patch paths')
    for name in names:
        path = common / name
        if path.is_file():
            if inventory.get(name) != {'sha256': digest(path.read_bytes()), 'executable': False}:
                raise ValueError('Common inventory mismatch: ' + name)
        elif name in inventory:
            raise ValueError('Missing Common file: ' + name)
    command = ['git', '-C', str(source), 'apply', '--directory=common', '--whitespace=error-all']
    subprocess.run(command + ['--check', '-'], input=patch, check=True)
    subprocess.run(command + ['-'], input=patch, check=True)
    for name in names:
        inventory[name] = {'sha256': digest((common / name).read_bytes()), 'executable': False}
    manifest['configs'].update({'CONFIG_ONYX_XMIPORT36_CPQ_COMPAT': 'y', 'CONFIG_MQ_IOSCHED_DEADLINE': 'y'})
    manifest['patch_series'].append({'path': REPLAY, 'sha256': expected_hash})
    replay_path.write_bytes(patch)
    index.write_text(json.dumps(inventory, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=True) + '\n', encoding='utf-8')


def verify_cpq_compat(output):
    config = set((output / '.config').read_text().splitlines())
    required = ('CONFIG_ONYX_XMIPORT36_CPQ_COMPAT=y', 'CONFIG_MQ_IOSCHED_DEADLINE=y')
    missing = [line for line in required if line not in config]
    if missing:
        raise ValueError('Missing CPQ scheduler compatibility: ' + ', '.join(missing))
