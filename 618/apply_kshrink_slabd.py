"""Stage and verify the Onyx kshrink_slabd driver for the 6.18 DDK build."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-kshrink-slabd.patch')
REPLAY = 'patches/9006-xmiport36-kshrink-slabd.patch'
PATCH_SHA256 = '868d8c22cad37fc288ea34d5b7cda23185c78a8adb3f2d9a259e7698d67625eb'
BASE_MANIFEST = '6a1bbb209b422a209a05d0312567a89fc1f41451a0700be37ff1ea88e1e16762'
BASE_POLICY = '77fbe51f47ea7b9148d4f12455d6b313a4eb1b347996e2f8403f0f8c5dad92fa'
BASE_FILES = {'Kconfig': '18ee1c16e5edcbed11ed3b676d58724cf82ce55218108c5d85f95b524be331b3', 'platform_defconfig': 'a1d2423620a7ecc1bb99086c42ff311b355919249220e40ab086c2523066f4ba'}
SOURCES = ('drivers/xiaomi/kshrink_slabd/shrink_async.c',)
CONFIG = {'CONFIG_ONYX_KSHRINK_SLABD=m', 'CONFIG_ONYX_IO_MONITOR=m',
          'CONFIG_ARM64=y', 'CONFIG_SMP=y', 'CONFIG_MEMCG=y', 'CONFIG_CPU_FREQ=y',
          'CONFIG_FREEZER=y', 'CONFIG_TRACEPOINTS=y', 'CONFIG_MODVERSIONS=y',
          'CONFIG_ANDROID_VENDOR_HOOKS=y'}
POLICY = {
    'name': 'onyx-kshrink-slabd',
    'modules': ['kshrink_slabd.ko'],
    'ship': ['vendor_ramdisk'],
    'load': {'vendor_ramdisk': ['modules.load', 'modules.load.recovery']},
    'reason': 'Preserve Onyx normal boot and recovery requests for kshrink_slabd.ko.',
}
COMPONENT = {
    'kind': 'vendor_ddk',
    'rule': 'ddk_module',
    'name': 'kshrink_slabd',
    'attrs': {
        'srcs': list(SOURCES),
        'out': 'kshrink_slabd.ko',
        'kconfig': 'Kconfig',
        'defconfig': 'platform_defconfig',
        'visibility': ['//visibility:public'],
    },
}


def apply_kshrink_slabd(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('kshrink_slabd patch digest mismatch')
    source_patch, _ = patch.split(b'diff --git a/Kconfig ', 1)
    inventory_path = port / 'module-source-hashes.json'
    inventory_bytes = inventory_path.read_bytes()
    if digest(inventory_bytes) != BASE_MANIFEST:
        raise ValueError('kshrink_slabd requires the verified io_monitor module inventory')
    inventory = json.loads(inventory_bytes)
    replay = port / REPLAY
    if (replay.exists() or replay.is_symlink() or not replay.parent.is_dir()
            or replay.parent.is_symlink() or modules.is_symlink()):
        raise ValueError('Unexpected kshrink_slabd staging path')
    if any(inventory.get(name) != expected for name, expected in BASE_FILES.items()):
        raise ValueError('kshrink_slabd requires the reviewed Onyx DDK configuration')
    policy_path = port / 'module-loading.json'
    if policy_path.is_symlink() or digest(policy_path.read_bytes()) != BASE_POLICY:
        raise ValueError('Unexpected kshrink_slabd loading policy preimage')
    loading = runpy.run_path(str(port / 'module_loading.py'))
    policy = loading['load_policy'](policy_path)
    policy['groups'].append(POLICY)
    paths = [modules / name for name in SOURCES]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError('kshrink_slabd source staging path already exists')
    for name, expected in BASE_FILES.items():
        if digest((modules / name).read_bytes()) != expected:
            raise ValueError(f'Unexpected kshrink_slabd configuration preimage: {name}')
    catalog_path = port / 'components.json'
    catalog_bytes = catalog_path.read_bytes()
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = json.loads(catalog_bytes)
    catalog['check_generated'](port, data)
    if any(component['name'] == 'kshrink_slabd' for component in data['components']):
        raise ValueError('kshrink_slabd catalog entry already exists')
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if (build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode()
            or digest(build.read_bytes()) != inventory.get('BUILD.bazel')):
        raise ValueError('kshrink_slabd BUILD.bazel preimage differs from the inventory')
    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    rows = [row.decode().split('\t', 2) for row in summary.split(b'\0') if row]
    changed = {row[2] for row in rows}
    if (changed != {'modules/' + name for name in SOURCES} | {'modules/Kconfig', 'modules/platform_defconfig'}
            or len(rows) != len(SOURCES) + len(BASE_FILES)):
        raise ValueError('Unexpected kshrink_slabd patch file list')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    data['components'].append(COMPONENT)
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected kshrink_slabd catalog projection changes')
    for name in SOURCES:
        inventory[name] = digest((modules / name).read_bytes())
    for name in BASE_FILES:
        inventory[name] = digest((modules / name).read_bytes())
        (port / name).write_bytes((modules / name).read_bytes())
    (modules / 'BUILD.bazel').write_bytes(generated['BUILD.bazel'].encode())
    (port / 'BUILD.bazel').write_bytes(generated['BUILD.bazel'].encode())
    (port / 'components.json').write_bytes(json_bytes(data))
    inventory['BUILD.bazel'] = digest((modules / 'BUILD.bazel').read_bytes())
    inventory_path.write_bytes(json_bytes(dict(sorted(inventory.items()))))
    (port / 'modules.json').write_bytes(generated['modules.json'].encode())
    # stage.py copies these local configuration files after replaying patches.
    replay.write_bytes(source_patch)
    policy_path.write_bytes(json_bytes(policy))
    loading['load_policy'](policy_path)
    catalog['check_generated'](port, data)
    return data


def verify_kshrink_slabd(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    report_path = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (report_path / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('kshrink_slabd raw and ROM build receipts differ')

    def checked_raw(name):
        path = report_path / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('kshrink_slabd raw input digest differs for ' + name)
        return path

    module_manifest = checked_raw('inputs/module-source-hashes.json')
    if (digest(module_manifest.read_bytes()) != receipt['source']['module_manifest']
            or module_manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes()) != json.loads(module_manifest.read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() !=
               (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('kshrink_slabd build used different staged sources')

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('kshrink_slabd requires the Onyx balanced 6.18.66 build')
    config = set(checked_raw('platform/kshrink_slabd.config').read_text().splitlines())
    if not CONFIG <= config:
        raise ValueError('kshrink_slabd configuration is incomplete')

    for name in ('module-loading.json', 'components.json', 'modules.json',
                 'Kconfig', 'platform_defconfig', 'BUILD.bazel'):
        if checked_raw('inputs/' + name).read_bytes() != (source / 'port' / name).read_bytes():
            raise ValueError('kshrink_slabd source and raw inputs differ for ' + name)
    catalog = json.loads((source / 'port/components.json').read_bytes())
    if [x for x in catalog['components'] if x.get('name') == 'kshrink_slabd'] != [COMPONENT]:
        raise ValueError('Incorrect kshrink_slabd DDK component')
    policy = runpy.run_path(str(source / 'port/module_loading.py'))['load_policy']()
    if policy['groups'].count(POLICY) != 1:
        raise ValueError('Missing kshrink_slabd loading policy')

    module = output / 'kshrink_slabd.ko'
    sha = digest(module.read_bytes())
    if (receipt['sha256'].get(module.name) != sha
            or checked_raw('platform/kshrink_slabd.ko').read_bytes() != module.read_bytes()):
        raise ValueError('kshrink_slabd raw and ROM modules differ')
    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    info = {}
    for item in parser['elf_sections'](module)['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            info.setdefault(key, []).append(value)
    magic = info.get('vermagic', [''])[0].split()
    if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
            or info.get('name') != ['kshrink_slabd'] or info.get('license') != ['GPL v2']
            or info.get('built_with') != ['DDK'] or info.get('depends') != ['']
            or info.get('alias') or info.get('parmtype')):
        raise ValueError('Unexpected kshrink_slabd DDK metadata')
    rows = [x for x in report['module_verification'] if x['module'] == module.name]
    imports = parser['versioned_imports'](module)
    required = {'module_layout', '__tracepoint_android_vh_shrink_slab_bypass',
                'tracepoint_probe_register', 'tracepoint_probe_unregister', 'shrink_slab',
                'kthread_create_on_node', 'kthread_stop', 'kthread_should_stop',
                'cpufreq_cpu_get', 'cpufreq_cpu_put', 'set_cpus_allowed_ptr',
                'set_freezable', 'wait_for_completion', 'complete'}
    if (len(rows) != 1 or rows[0]['sha256'] != sha or rows[0]['depends'] or rows[0]['aliases']
            or rows[0]['imports_checked'] != len(imports) or not required <= imports.keys()):
        raise ValueError('Missing kshrink_slabd ABI verification or callbacks')
    core = checked_raw('gki/kernel_aarch64_Module.symvers')
    if core.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Inconsistent kshrink_slabd core symbol inventory')
    exports = read_symvers(core)
    for name, crc in imports.items():
        entry = exports.get(name)
        if not entry or provider_name(entry) != 'vmlinux' or entry[0] != crc:
            raise ValueError('Incorrect kshrink_slabd provider or CRC for ' + name)
    admission = report['core_import_admission_validation']
    if (admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(module.name) != sha
            or admission['vmlinux_sha256'] != report['sha256']['gki/vmlinux']):
        raise ValueError('Missing kshrink_slabd core export admission')
    direct = parser['verify_vendor_core_imports']([module], checked_raw('gki/vmlinux'))
    if direct['status'] != 'PASS' or direct['core_imports_checked'] != len(imports):
        raise ValueError('Incomplete direct GKI validation for kshrink_slabd')
    verify_lists(output, receipt)
    print(f'Verified kshrink_slabd.ko {sha}, {len(imports)} versioned imports, normal boot and recovery')
    return len(imports)


def verify_lists(output, receipt):
    # The pinned source-ROM exporter ships all DDK modules on both vendor partitions.
    # Only the ramdisk requests automatic loading. Recovery uses original requests too.
    for part in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        for suffix in (['modules', 'modules.load', 'modules.load.recovery']
                       if part == 'vendor_ramdisk' else ['modules', 'modules.load']):
            path = output / (part + '.' + suffix)
            if path.is_symlink() or digest(path.read_bytes()) != receipt['sha256'].get(path.name):
                raise ValueError('Inconsistent kshrink_slabd list digest for ' + path.name)
            expected = part == 'vendor_ramdisk' or (part == 'vendor_dlkm' and suffix == 'modules')
            names = path.read_text().splitlines()
            if expected and names.count('io_monitor.ko') != 1:
                raise ValueError('Lost io_monitor in ' + path.name)
            if names.count('kshrink_slabd.ko') != int(expected) or 'kshrink-slabd.ko' in names:
                raise ValueError('Unexpected kshrink_slabd placement in ' + path.name)
