"""Stage the Xiaomi accessory fan module on top of the reviewed 6.18 stack."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-mca-pwm-fan.patch')
PATCH_SHA256 = '85fb387f086b656d58d628eb7209ea93b666fef25155cd64fc53a704eaf5b104'
REPLAY = 'patches/9008-xmiport36-mca-pwm-fan.patch'
SOURCES = ('drivers/power/supply/mca/mca_hardware_monitor/mca_pwm_fan.c',)
BASE_FILES = ('Kconfig', 'platform_defconfig')
BASE_MANIFEST = '9cde817045059c9557ccc1d01b23afa868cc96b62b76709ae9bb2c93144daed9'
BASE_POLICY = 'ffc39fcb9f5c1ebecd90b5fd48b615856dd89a8947dd8610557212509da84152'
CONFIG = {'CONFIG_ONYX_MCA_PWM_FAN=m', 'CONFIG_ARM64=y', 'CONFIG_PWM=y',
          'CONFIG_OF=y', 'CONFIG_REGULATOR=y', 'CONFIG_GPIOLIB_LEGACY=y', 'CONFIG_MODVERSIONS=y'}
PROVIDERS = ('mca_log', 'mca_hwid', 'mca_sysfs', 'mca_parse_dts', 'mca_event')
ALIASES = {'platform:pwm-fan', 'of:N*T*Cxm,xm-pwm-fan', 'of:N*T*Cxm,xm-pwm-fanC*'}
COMPONENT = {
    'kind': 'vendor_ddk',
    'rule': 'ddk_module',
    'name': 'mca_pwm_fan',
    'attrs': {
        'srcs': list(SOURCES),
        'deps': [':mca_headers', *(':' + name for name in PROVIDERS)],
        'out': 'mca_pwm_fan.ko',
        'kconfig': 'Kconfig',
        'defconfig': 'platform_defconfig',
        'visibility': ['//visibility:public'],
    },
}
POLICY = {
    'name': 'onyx-mca-pwm-fan',
    'modules': ['mca_pwm_fan.ko'],
    'ship': ['vendor_ramdisk', 'vendor_dlkm'],
    'load': {
        'vendor_ramdisk': ['modules.load.recovery'],
        'vendor_dlkm': ['modules.load'],
    },
    'reason': 'Match X-MiPort 36 accessory fan requests in recovery and vendor_dlkm.',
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


def apply_mca_pwm_fan(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('mca_pwm_fan patch digest mismatch')
    replay = port / REPLAY
    if replay.exists() or replay.is_symlink() or not replay.parent.is_dir() or replay.parent.is_symlink():
        raise ValueError('mca_pwm_fan replay path already exists or is unsafe')
    inventory_path = port / 'module-source-hashes.json'
    policy_path = port / 'module-loading.json'
    if (inventory_path.is_symlink() or digest(inventory_path.read_bytes()) != BASE_MANIFEST
            or policy_path.is_symlink() or digest(policy_path.read_bytes()) != BASE_POLICY):
        raise ValueError('mca_pwm_fan requires the verified lb inventory and loading policy')
    inventory = json.loads(inventory_path.read_bytes())
    for name in (*BASE_FILES, 'BUILD.bazel'):
        for root in (port, modules):
            path = root / name
            if path.is_symlink() or digest(path.read_bytes()) != inventory[name]:
                raise ValueError('Unexpected mca_pwm_fan preimage for ' + str(path))
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = catalog['load_catalog'](port / 'components.json')
    catalog['check_generated'](port, data)
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode():
        raise ValueError('mca_pwm_fan catalog projection preimage differs')
    if any(item.get('name') == 'mca_pwm_fan' for item in data['components']):
        raise ValueError('mca_pwm_fan component already exists')
    if any((modules / name).exists() or (modules / name).is_symlink() for name in SOURCES):
        raise ValueError('mca_pwm_fan source path already exists')

    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    changed = {row.decode().split('\t', 2)[2]
               for row in summary.split(b'\0') if row}
    expected = {'modules/' + name for name in (*SOURCES, *BASE_FILES)}
    if changed != expected or summary.count(b'\0') != len(expected):
        raise ValueError(f'unexpected mca_pwm_fan patch file set: {sorted(changed)}')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)

    data['components'].append(COMPONENT)
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('unexpected mca_pwm_fan catalog projection changes')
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
    policy = loading['load_policy'](policy_path)
    if any(group.get('name') == POLICY['name'] for group in policy['groups']):
        raise ValueError('mca_pwm_fan loading policy already exists')
    policy['groups'].append(POLICY)
    policy_path.write_bytes(json_bytes(policy))
    loading['load_policy'](policy_path)
    replay.write_bytes(replay_patch(patch))
    catalog['check_generated'](port, data)
    return data


def verify_mca_pwm_fan(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    report_path = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (report_path / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('mca_pwm_fan raw and ROM build receipts differ')

    def checked_raw(name):
        path = report_path / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('mca_pwm_fan raw input digest differs for ' + name)
        return path

    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256 or (source / 'port' / REPLAY).read_bytes() != replay_patch(patch):
        raise ValueError('Unexpected mca_pwm_fan source replay patch')
    module_manifest = checked_raw('inputs/module-source-hashes.json')
    if (digest(module_manifest.read_bytes()) != receipt['source']['module_manifest']
            or module_manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes()) != json.loads(module_manifest.read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() !=
               (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('mca_pwm_fan build used different staged sources')

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('mca_pwm_fan requires the Onyx balanced 6.18.66 build')
    config = set(checked_raw('platform/mca_pwm_fan.config').read_text().splitlines())
    if not CONFIG <= config:
        raise ValueError('mca_pwm_fan configuration is incomplete')

    for name in ('module-loading.json', 'components.json', 'modules.json',
                 'Kconfig', 'platform_defconfig', 'BUILD.bazel'):
        if checked_raw('inputs/' + name).read_bytes() != (source / 'port' / name).read_bytes():
            raise ValueError('mca_pwm_fan source and raw inputs differ for ' + name)
    catalog = json.loads((source / 'port/components.json').read_bytes())
    if [x for x in catalog['components'] if x.get('name') == 'mca_pwm_fan'] != [COMPONENT]:
        raise ValueError('Incorrect mca_pwm_fan DDK component')
    policy = runpy.run_path(str(source / 'port/module_loading.py'))['load_policy']()
    if policy['groups'].count(POLICY) != 1:
        raise ValueError('Missing mca_pwm_fan loading policy')

    module = output / 'mca_pwm_fan.ko'
    sha = digest(module.read_bytes())
    if (receipt['sha256'].get(module.name) != sha
            or checked_raw('platform/mca_pwm_fan.ko').read_bytes() != module.read_bytes()):
        raise ValueError('mca_pwm_fan raw and ROM modules differ')
    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    info = {}
    for item in parser['elf_sections'](module)['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            info.setdefault(key, []).append(value)
    magic = info.get('vermagic', [''])[0].split()
    if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
            or info.get('name') != ['mca_pwm_fan'] or info.get('license') != ['GPL']
            or info.get('built_with') != ['DDK'] or set(info.get('depends', [''])[0].split(',')) != set(PROVIDERS)
            or set(info.get('alias', [])) != ALIASES or 'PWM' not in info.get('import_ns', [])):
        raise ValueError('Unexpected mca_pwm_fan DDK metadata')
    rows = [x for x in report['module_verification'] if x['module'] == module.name]
    imports = parser['versioned_imports'](module)
    required = {'module_layout', 'pwm_apply_might_sleep', 'regulator_enable', 'regulator_disable',
                'devm_fwnode_pwm_get', 'mca_event_report_uevent', 'mca_get_hwid_info',
                'mca_sysfs_create_link_group', 'mca_parse_dts_u32', '__mca_log_err'}
    if (len(rows) != 1 or rows[0]['sha256'] != sha
            or set(rows[0]['depends'].split(',')) != set(PROVIDERS) or set(rows[0]['aliases']) != ALIASES
            or rows[0]['imports_checked'] != len(imports) or not required <= imports.keys()):
        raise ValueError('Missing mca_pwm_fan ABI verification or callbacks')
    core = checked_raw('gki/kernel_aarch64_Module.symvers')
    if core.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Inconsistent mca_pwm_fan core symbol inventory')
    exports = read_symvers(core)
    core_count = len(imports.keys() & exports.keys())
    for provider in PROVIDERS:
        table = read_symvers(checked_raw('platform/' + provider + '_Module.symvers'))
        if table.keys() & exports.keys() or any(provider_name(entry) != provider for entry in table.values()):
            raise ValueError('Conflicting fan symbol provider ' + provider)
        exports.update(table)
    for name, crc in imports.items():
        entry = exports.get(name)
        if not entry or entry[0] != crc:
            raise ValueError('Incorrect mca_pwm_fan provider or CRC for ' + name)
    admission = report['core_import_admission_validation']
    if (admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(module.name) != sha
            or admission['vmlinux_sha256'] != report['sha256']['gki/vmlinux']):
        raise ValueError('Missing mca_pwm_fan core export admission')
    direct = parser['verify_vendor_core_imports']([module], checked_raw('gki/vmlinux'))
    if direct['status'] != 'PASS' or direct['core_imports_checked'] != core_count:
        raise ValueError('Incomplete direct GKI validation for mca_pwm_fan')
    verify_lists(output, receipt)
    print(f'Verified mca_pwm_fan.ko {sha}, {len(imports)} versioned imports, normal boot and recovery')
    return len(imports)


def verify_lists(output, receipt):
    expected = {
        'vendor_ramdisk.modules', 'vendor_ramdisk.modules.load.recovery',
        'vendor_dlkm.modules', 'vendor_dlkm.modules.load',
    }
    for part in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        suffixes = ['modules', 'modules.load']
        if part == 'vendor_ramdisk':
            suffixes.append('modules.load.recovery')
        for suffix in suffixes:
            path = output / (part + '.' + suffix)
            if path.is_symlink() or digest(path.read_bytes()) != receipt['sha256'].get(path.name):
                raise ValueError('Inconsistent mca_pwm_fan list digest for ' + path.name)
            names = [Path(row.strip()).name for row in path.read_text().splitlines()]
            if names.count('mca_pwm_fan.ko') != int(path.name in expected):
                raise ValueError('Unexpected mca_pwm_fan.ko placement in ' + path.name)
