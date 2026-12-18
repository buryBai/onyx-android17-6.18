"""Stage and verify the Onyx io_monitor driver for the 6.18 DDK build."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-io-monitor.patch')
REPLAY = 'patches/9005-xmiport36-io-monitor.patch'
PATCH_SHA256 = '0562a434e72c905754d5655669316fd140ec6583cd4a0c8fb7bfbcb358dcc212'
BASE_MANIFEST = 'd9ab1ee367d3013085a7da717791593893138c2352fe013ad2e531c87bf12373'
BASE_POLICY = '53fdd745c33707741987710c3eb47403bd3f51487cc7eecddcbb3b062786b585'
BASE_FILES = {'Kconfig': 'c8ac601fcee07d64d16e264904f210a43c15208776d459f6abd924c20824391c', 'platform_defconfig': '7712d28a9b9dfebe8f38eed5402e038ab6daabe3a432d64d5b8abb0588614d67'}
SOURCES = tuple('drivers/xiaomi/io_monitor/' + name for name in
                ('monitor.c', 'interfaces.c', 'io_monitor.h', 'f2fs_probes.c', 'f2fs_probes.h'))
CONFIG = {'CONFIG_ONYX_IO_MONITOR=m', 'CONFIG_MODVERSIONS=y', 'CONFIG_ARM64=y',
          'CONFIG_BLOCK=y', 'CONFIG_F2FS_FS=y', 'CONFIG_SCSI_UFSHCD=y', 'CONFIG_TRACEPOINTS=y',
          'CONFIG_ANDROID_VENDOR_HOOKS=y', 'CONFIG_TASK_IO_ACCOUNTING=y',
          'CONFIG_TASK_XACCT=y', 'CONFIG_PROC_FS=y'}
PARAMS = {'proc_show_enabled', 'block_monitor_enabled', 'f2fs_monitor_enabled',
          'ufs_monitor_enabled', 'iostat_enabled'}
POLICY = {
    'name': 'onyx-io-monitor',
    'modules': ['io_monitor.ko'],
    'ship': ['vendor_ramdisk'],
    'load': {'vendor_ramdisk': ['modules.load', 'modules.load.recovery']},
    'reason': 'Preserve Onyx normal boot and recovery requests for io_monitor.ko.',
}
COMPONENT = {
    'kind': 'vendor_ddk',
    'rule': 'ddk_module',
    'name': 'io_monitor',
    'attrs': {
        'srcs': list(SOURCES),
        'out': 'io_monitor.ko',
        'kconfig': 'Kconfig',
        'defconfig': 'platform_defconfig',
        'visibility': ['//visibility:public'],
    },
}


def apply_io_monitor(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('io_monitor patch digest mismatch')
    source_patch, _ = patch.split(b'diff --git a/Kconfig ', 1)
    inventory_path = port / 'module-source-hashes.json'
    inventory_bytes = inventory_path.read_bytes()
    if digest(inventory_bytes) != BASE_MANIFEST:
        raise ValueError('io_monitor requires the verified hardwareinfo module inventory')
    inventory = json.loads(inventory_bytes)
    replay = port / REPLAY
    if (replay.exists() or replay.is_symlink() or not replay.parent.is_dir()
            or replay.parent.is_symlink() or modules.is_symlink()):
        raise ValueError('Unexpected io_monitor staging path')
    if any(inventory.get(name) != expected for name, expected in BASE_FILES.items()):
        raise ValueError('io_monitor requires the reviewed Onyx DDK configuration')
    policy_path = port / 'module-loading.json'
    if policy_path.is_symlink() or digest(policy_path.read_bytes()) != BASE_POLICY:
        raise ValueError('Unexpected io_monitor loading policy preimage')
    loading = runpy.run_path(str(port / 'module_loading.py'))
    policy = loading['load_policy'](policy_path)
    policy['groups'].append(POLICY)
    paths = [modules / name for name in SOURCES]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError('io_monitor source staging path already exists')
    for name, expected in BASE_FILES.items():
        if digest((modules / name).read_bytes()) != expected:
            raise ValueError(f'Unexpected io_monitor configuration preimage: {name}')
    catalog_path = port / 'components.json'
    catalog_bytes = catalog_path.read_bytes()
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = json.loads(catalog_bytes)
    catalog['check_generated'](port, data)
    if any(component['name'] == 'io_monitor' for component in data['components']):
        raise ValueError('io_monitor catalog entry already exists')
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if (build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode()
            or digest(build.read_bytes()) != inventory.get('BUILD.bazel')):
        raise ValueError('io_monitor BUILD.bazel preimage differs from the inventory')
    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    rows = [row.decode().split('\t', 2) for row in summary.split(b'\0') if row]
    changed = {row[2] for row in rows}
    if (changed != {'modules/' + name for name in SOURCES} | {'modules/Kconfig', 'modules/platform_defconfig'}
            or len(rows) != len(SOURCES) + len(BASE_FILES)):
        raise ValueError('Unexpected io_monitor patch file list')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    data['components'].append(COMPONENT)
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected io_monitor catalog projection changes')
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


def verify_io_monitor(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    report_path = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (report_path / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('io_monitor raw and ROM build receipts differ')

    def checked_raw(name):
        path = report_path / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('io_monitor raw input digest differs for ' + name)
        return path

    module_manifest = checked_raw('inputs/module-source-hashes.json')
    if (digest(module_manifest.read_bytes()) != receipt['source']['module_manifest']
            or module_manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes()) != json.loads(module_manifest.read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() !=
               (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('io_monitor build used different staged sources')

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('io_monitor requires the Onyx balanced 6.18.66 build')
    config = set(checked_raw('platform/io_monitor.config').read_text().splitlines())
    if not CONFIG <= config:
        raise ValueError('io_monitor configuration is incomplete')

    for name in ('module-loading.json', 'components.json', 'modules.json',
                 'Kconfig', 'platform_defconfig', 'BUILD.bazel'):
        if checked_raw('inputs/' + name).read_bytes() != (source / 'port' / name).read_bytes():
            raise ValueError('io_monitor source and raw inputs differ for ' + name)
    catalog = json.loads((source / 'port/components.json').read_bytes())
    if [x for x in catalog['components'] if x.get('name') == 'io_monitor'] != [COMPONENT]:
        raise ValueError('Incorrect io_monitor DDK component')
    policy = runpy.run_path(str(source / 'port/module_loading.py'))['load_policy']()
    if policy['groups'].count(POLICY) != 1:
        raise ValueError('Missing io_monitor loading policy')

    module = output / 'io_monitor.ko'
    sha = digest(module.read_bytes())
    if (receipt['sha256'].get(module.name) != sha
            or checked_raw('platform/io_monitor.ko').read_bytes() != module.read_bytes()):
        raise ValueError('io_monitor raw and ROM modules differ')
    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    info = {}
    for item in parser['elf_sections'](module)['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            info.setdefault(key, []).append(value)
    magic = info.get('vermagic', [''])[0].split()
    if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
            or info.get('name') != ['io_monitor'] or info.get('license') != ['GPL v2']
            or info.get('built_with') != ['DDK'] or info.get('depends') != ['']
            or info.get('alias') or sorted(info.get('parmtype', [])) != sorted(p + ':bool' for p in PARAMS)):
        raise ValueError('Unexpected io_monitor DDK metadata or parameters')
    rows = [x for x in report['module_verification'] if x['module'] == module.name]
    imports = parser['versioned_imports'](module)
    required = {'module_layout', 'for_each_kernel_tracepoint', 'tracepoint_probe_register',
                'tracepoint_probe_unregister', 'misc_register', 'misc_deregister'}
    required.update('__tracepoint_' + name for name in (
        'block_bio_queue', 'block_getrq', 'block_rq_insert', 'block_rq_issue', 'block_rq_complete',
        'android_vh_filemap_read', 'android_vh_filemap_map_pages',
        'android_vh_ufs_send_command', 'android_vh_ufs_compl_command'))
    if (len(rows) != 1 or rows[0]['sha256'] != sha or rows[0]['depends'] or rows[0]['aliases']
            or rows[0]['imports_checked'] != len(imports) or not required <= imports.keys()):
        raise ValueError('Missing io_monitor ABI verification or callbacks')
    core = checked_raw('gki/kernel_aarch64_Module.symvers')
    if core.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Inconsistent io_monitor core symbol inventory')
    exports = read_symvers(core)
    for name, crc in imports.items():
        entry = exports.get(name)
        if not entry or provider_name(entry) != 'vmlinux' or entry[0] != crc:
            raise ValueError('Incorrect io_monitor provider or CRC for ' + name)
    admission = report['core_import_admission_validation']
    if (admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(module.name) != sha
            or admission['vmlinux_sha256'] != report['sha256']['gki/vmlinux']):
        raise ValueError('Missing io_monitor core export admission')
    verify_lists(output, receipt)
    print(f'Verified io_monitor.ko {sha}, {len(imports)} versioned imports, normal boot and recovery')
    return len(imports)


def verify_lists(output, receipt):
    # The pinned source-ROM exporter ships all DDK modules on both vendor partitions.
    # Only the ramdisk requests automatic loading. Recovery uses original requests too.
    for part in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        for suffix in (['modules', 'modules.load', 'modules.load.recovery']
                       if part == 'vendor_ramdisk' else ['modules', 'modules.load']):
            path = output / (part + '.' + suffix)
            if path.is_symlink() or digest(path.read_bytes()) != receipt['sha256'].get(path.name):
                raise ValueError('Inconsistent io_monitor list digest for ' + path.name)
            expected = part == 'vendor_ramdisk' or (part == 'vendor_dlkm' and suffix == 'modules')
            names = path.read_text().splitlines()
            if names.count('io_monitor.ko') != int(expected) or 'io-monitor.ko' in names:
                raise ValueError('Unexpected io_monitor placement in ' + path.name)
