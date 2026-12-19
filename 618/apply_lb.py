"""Stage the Xiaomi launch booster module on top of the reviewed 6.18 stack."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes

PATCH = Path(__file__).with_name('onyx-618-xmiport36-lb.patch')
PATCH_SHA256 = '9faae3cfa2c145a9d03f10586cc344a5a8fda28f30ea6ef82fc38501c5645c10'
REPLAY = 'patches/9007-xmiport36-lb.patch'
SOURCES = (
    'drivers/xiaomi/lb/lb.h',
    'drivers/xiaomi/lb/lb_main.c',
    'drivers/xiaomi/lb/lb_cold.c',
    'drivers/xiaomi/lb/lb_hot.c',
    'drivers/xiaomi/lb/lb_pkg.c',
)
BASE_FILES = ('Kconfig', 'platform_defconfig')
COMPONENT = {
    'kind': 'vendor_ddk',
    'rule': 'ddk_module',
    'name': 'lb',
    'attrs': {
        'srcs': list(SOURCES),
        'out': 'lb.ko',
        'kconfig': 'Kconfig',
        'defconfig': 'platform_defconfig',
        'visibility': ['//visibility:public'],
    },
}
POLICY = {
    'name': 'onyx-lb',
    'modules': ['lb.ko'],
    'ship': ['vendor_ramdisk', 'vendor_dlkm'],
    'load': {
        'vendor_ramdisk': ['modules.load', 'modules.load.recovery'],
        'vendor_dlkm': ['modules.load'],
    },
    'reason': 'Provide the Xiaomi launch booster required by the X-MiPort 36 userspace.',
}


def replay_patch(patch):
    """Keep only source additions in the replay stream.

    Kconfig and platform_defconfig are tracked as local generated inputs. If
    they remain in a replay patch, the source importer treats them as external
    source preimages and rejects the provenance.
    """
    sections = []
    for section in patch.split(b'diff --git ')[1:]:
        header = section.split(b'\n', 1)[0]
        if header in (b'a/Kconfig b/Kconfig', b'a/platform_defconfig b/platform_defconfig'):
            continue
        sections.append(b'diff --git ' + section)
    return b''.join(sections)


def apply_lb(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('lb patch digest mismatch')
    replay = port / REPLAY
    if replay.exists() or replay.is_symlink() or not replay.parent.is_dir():
        raise ValueError('lb replay path already exists or is unsafe')
    inventory_path = port / 'module-source-hashes.json'
    inventory = json.loads(inventory_path.read_bytes())
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = catalog['load_catalog'](port / 'components.json')
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode():
        raise ValueError('lb catalog projection preimage differs')
    if any(item.get('name') == 'lb' for item in data['components']):
        raise ValueError('lb component already exists')
    if any((modules / name).exists() or (modules / name).is_symlink() for name in SOURCES):
        raise ValueError('lb source path already exists')

    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=nowarn']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    changed = {row.decode().split('\t', 2)[2]
               for row in summary.split(b'\0') if row}
    expected = {'modules/' + name for name in (*SOURCES, *BASE_FILES)}
    if changed != expected:
        raise ValueError(f'unexpected lb patch file set: {sorted(changed)}')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)

    data['components'].append(COMPONENT)
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('unexpected lb catalog projection changes')
    for name in SOURCES + BASE_FILES:
        inventory[name] = digest((modules / name).read_bytes())
        if name in BASE_FILES:
            (port / name).write_bytes((modules / name).read_bytes())
    updated_build = generated['BUILD.bazel'].encode()
    modules.joinpath('BUILD.bazel').write_bytes(updated_build)
    port.joinpath('BUILD.bazel').write_bytes(updated_build)
    port.joinpath('components.json').write_bytes(json_bytes(data))
    port.joinpath('modules.json').write_bytes(generated['modules.json'].encode())
    inventory['BUILD.bazel'] = digest(updated_build)
    inventory_path.write_bytes(json_bytes(dict(sorted(inventory.items()))))

    loading = runpy.run_path(str(port / 'module_loading.py'))
    policy_path = port / 'module-loading.json'
    policy = loading['load_policy'](policy_path)
    if any(group.get('name') == POLICY['name'] for group in policy['groups']):
        raise ValueError('lb loading policy already exists')
    policy['groups'].append(POLICY)
    policy_path.write_bytes(json_bytes(policy))
    loading['load_policy'](policy_path)
    replay.write_bytes(replay_patch(patch))
    catalog['check_generated'](port, data)
    return data


def verify_lb(source, output):
    source, output = Path(source), Path(output)
    module = output / 'lb.ko'
    if not module.is_file():
        raise ValueError('lb.ko is missing from the ROM output')
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    sha = digest(module.read_bytes())
    if receipt.get('sha256', {}).get('lb.ko') != sha:
        raise ValueError('lb.ko is not recorded in the build receipt')
    config = set((output / '.config').read_text().splitlines())
    if 'CONFIG_MI_LB=m' not in config:
        raise ValueError('CONFIG_MI_LB=m is missing')
    for partition in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        names = (output / (partition + '.modules')).read_text().splitlines()
        expected = 1 if partition in ('vendor_ramdisk', 'vendor_dlkm') else 0
        if names.count('lb.ko') != expected:
            raise ValueError(f'lb.ko placement differs in {partition}')
    print(f'Verified lb.ko placement and receipt, SHA-256 {sha}')
