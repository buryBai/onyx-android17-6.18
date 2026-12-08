"""Stage the Cirrus haptics compile test on top of the TLS and cMillet build."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

PATCH = Path(__file__).with_name('onyx-618-cirrus-cs-dsp.patch')
REPLAY = 'patches/hyperos-cirrus-cs-dsp.patch'
MODULES = {
    'cs_dsp.ko': 'CONFIG_FW_CS_DSP',
    'cl_dsp-core.ko': 'CONFIG_FW_CL_DSP',
    'cs40l26-core.ko': 'CONFIG_INPUT_CS40L26',
    'cs40l26-i2c.ko': 'CONFIG_INPUT_CS40L26_I2C',
    'snd-soc-cs40l26.ko': 'CONFIG_SND_SOC_CS40L26',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def apply_cirrus(source, expected_hash):
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('Cirrus overlay digest mismatch')
    common = source / 'common'
    index = source / 'port/common-source-hashes.json'
    manifest_path = source / 'port/features/manifest.json'
    replay_path = manifest_path.parent / REPLAY
    inventory = json.loads(index.read_bytes())
    manifest = json.loads(manifest_path.read_bytes())
    names = [m.decode() for m in re.findall(rb'^\+\+\+ b/([a-zA-Z0-9_.,/\-]+)$', patch, re.M)]
    if not names or len(set(names)) != len(names) or replay_path.exists():
        raise ValueError('Unexpected Cirrus patch paths')
    for name in names:
        path = common / name
        if path.is_file():
            if inventory.get(name) != {'sha256': digest(path.read_bytes()), 'executable': False}:
                raise ValueError('Common inventory mismatch: ' + name)
        elif name in inventory:
            raise ValueError('Missing Common file: ' + name)
    for config in MODULES.values():
        if config in manifest['configs']:
            raise ValueError('Cirrus config already configured: ' + config)
    command = ['git', '-C', str(source), 'apply', '--directory=common', '--whitespace=error-all']
    subprocess.run(command + ['--check', '-'], input=patch, check=True)
    subprocess.run(command + ['-'], input=patch, check=True)
    for name in names:
        inventory[name] = {'sha256': digest((common / name).read_bytes()), 'executable': False}
    manifest['configs'].update(dict.fromkeys(MODULES.values(), 'm'))
    manifest['patch_series'].append({'path': REPLAY, 'sha256': expected_hash})
    replay_path.write_bytes(patch)
    index.write_text(json.dumps(inventory, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=True) + '\n', encoding='utf-8')


def verify_cirrus(output):
    config = set((output / '.config').read_text().splitlines())
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    for module, key in MODULES.items():
        data = (output / module).read_bytes()
        if (key + '=m' not in config or data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\xb7\x00'
                or receipt['sha256'].get(module) != digest(data)):
            raise ValueError('Missing verified ARM64 Cirrus module: ' + module)
