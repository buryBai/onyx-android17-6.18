"""Stage and verify the Onyx hangdetect driver for the 6.18 DDK build."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-hangdetect.patch')
REPLAY = 'patches/9003-xmiport36-hangdetect.patch'
PATCH_SHA256 = 'ead371da54ff2c0a7fbe2e4a69b29421af3da9abc29a7705c26cb2802b12e97d'
BASE_MANIFEST = 'f7db1ef03a6f509bde184a914aabaa88b426d082e872a8248e3ce76405845908'
BASE_FILES = {
    'Kconfig': '4988cc9a0e5932e69807b2e7e4dfc64ec7f738012e15e3780e7b2afc21f7ff23',
    'platform_defconfig': '600f5d906b46ee0877344ad534e583f4ef75ac7c1ca8b771b56c139609d47253',
}
SOURCES = (
    'drivers/xiaomi/hangdetect/hang_detect.c',
    'drivers/xiaomi/hangdetect/hang_unwind.c',
    'drivers/xiaomi/hangdetect/hang_detect.h',
    'drivers/xiaomi/hangdetect/hang_unwind.h',
)
CONFIG = {
    'CONFIG_MI_HANG_DETECT=m',
    'CONFIG_MI_HANG_DETECT_LOG=y',
    'CONFIG_QCOM_MINIDUMP=m',
    'CONFIG_MODVERSIONS=y',
}


def apply_hangdetect(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('Hangdetect patch digest mismatch')
    source_patch, _ = patch.split(b'diff --git a/Kconfig ', 1)
    inventory_path = port / 'module-source-hashes.json'
    inventory_bytes = inventory_path.read_bytes()
    if digest(inventory_bytes) != BASE_MANIFEST:
        raise ValueError('Hangdetect requires the verified MSC06A module inventory')
    inventory = json.loads(inventory_bytes)
    replay = port / REPLAY
    if (replay.exists() or replay.is_symlink() or not replay.parent.is_dir()
            or replay.parent.is_symlink() or modules.is_symlink()):
        raise ValueError('Unexpected hangdetect staging path')
    if any(inventory.get(name) != expected for name, expected in BASE_FILES.items()):
        raise ValueError('Hangdetect requires the reviewed Onyx DDK configuration')
    paths = [modules / name for name in SOURCES]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError('Hangdetect source staging path already exists')
    for name, expected in BASE_FILES.items():
        if digest((modules / name).read_bytes()) != expected:
            raise ValueError(f'Unexpected hangdetect configuration preimage: {name}')
    catalog_path = port / 'components.json'
    catalog_bytes = catalog_path.read_bytes()
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = json.loads(catalog_bytes)
    catalog['check_generated'](port, data)
    if any(component['name'] == 'hangdetect' for component in data['components']):
        raise ValueError('Hangdetect catalog entry already exists')
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if (build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode()
            or digest(build.read_bytes()) != inventory.get('BUILD.bazel')):
        raise ValueError('Hangdetect BUILD.bazel preimage differs from the inventory')
    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    rows = [row.decode().split('\t', 2) for row in summary.split(b'\0') if row]
    changed = {row[2] for row in rows}
    if (changed != {'modules/' + name for name in SOURCES} | {'modules/Kconfig', 'modules/platform_defconfig'}
            or len(rows) != 6):
        raise ValueError('Unexpected hangdetect patch file list')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    data['components'].append({
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': 'hangdetect',
        'attrs': {
            'srcs': list(SOURCES),
            'out': 'hangdetect.ko',
            'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig',
            'deps': [':minidump', ':minidump_headers'],
            'visibility': ['//visibility:public'],
        },
    })
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected hangdetect catalog projection changes')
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
    catalog['check_generated'](port, data)
    return data


def verify_hangdetect(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    report_path = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (report_path / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('Hangdetect raw and ROM build receipts differ')

    def checked_raw(name):
        path = report_path / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('Hangdetect raw input digest differs for ' + name)
        return path

    module_manifest = checked_raw('inputs/module-source-hashes.json')
    if (digest(module_manifest.read_bytes()) != receipt['source']['module_manifest']
            or module_manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes()) != json.loads(module_manifest.read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() !=
               (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('Hangdetect build used different staged sources')

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('Hangdetect requires the Onyx balanced 6.18.66 build')
    config = set(checked_raw('platform/hangdetect.config').read_text().splitlines())
    if not CONFIG <= config:
        raise ValueError('Hangdetect configuration is incomplete')

    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    sha = digest((output / 'hangdetect.ko').read_bytes())
    if (receipt['sha256'].get('hangdetect.ko') != sha
            or report['sha256'].get('platform/hangdetect.ko') != sha
            or checked_raw('platform/hangdetect.ko').read_bytes() != (output / 'hangdetect.ko').read_bytes()):
        raise ValueError('Hangdetect module differs from the raw build receipt')
    sections = parser['elf_sections'](output / 'hangdetect.ko')
    info = {}
    for item in sections['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            info.setdefault(key, []).append(value)
    magic = info.get('vermagic', [''])[0].split()
    if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
            or info.get('name') != ['hangdetect'] or info.get('license') != ['GPL']
            or info.get('built_with') != ['DDK']
            or info.get('depends') != ['minidump'] or info.get('alias')):
        raise ValueError('Hangdetect module metadata or minidump dependency differs')

    components = json.loads(checked_raw('inputs/components.json').read_bytes())
    catalog_item = next((item for item in components['components']
                         if item.get('name') == 'hangdetect'), None)
    minidump = next((item for item in components['components']
                     if item.get('name') == 'minidump'), None)
    if (not catalog_item or not minidump
            or catalog_item.get('attrs', {}).get('deps') != [':minidump', ':minidump_headers']):
        raise ValueError('Hangdetect DDK catalog dependency on minidump is missing')

    module_rows = {row['module']: row for row in report['module_verification']}
    row = module_rows.get('hangdetect.ko')
    if not row or row['sha256'] != sha or row['depends'] != 'minidump' or row['aliases']:
        raise ValueError('Hangdetect module ABI verification is missing')

    core_path = checked_raw('gki/kernel_aarch64_Module.symvers')
    provider_path = checked_raw('platform/minidump_Module.symvers')
    if core_path.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Hangdetect GKI or minidump provider symbol inventory differs')
    core_exports = read_symvers(core_path)
    provider_exports = read_symvers(provider_path)
    imports = parser['versioned_imports'](output / 'hangdetect.ko')
    provider_imports = {name for name in imports if name in provider_exports}
    if provider_imports != {'msm_minidump_add_region'} or 'module_layout' not in imports:
        raise ValueError('Hangdetect imports unexpected symbols from minidump')
    for symbol, crc in imports.items():
        if symbol in provider_imports:
            entry = provider_exports[symbol]
            if provider_name(entry) != 'minidump' or entry[0] != crc or entry[2] != 'EXPORT_SYMBOL_GPL':
                raise ValueError('Hangdetect minidump ABI CRC differs for ' + symbol)
        else:
            expected = core_exports.get(symbol)
            if not expected or expected[0] != crc or provider_name(expected) != 'vmlinux':
                raise ValueError('Hangdetect GKI ABI differs for ' + symbol)
    admission = report['core_import_admission_validation']
    if admission['status'] != 'PASS' or admission['vendor_module_sha256'].get('hangdetect.ko') != sha:
        raise ValueError('Hangdetect lacks the build-time core import admission check')

    for partition in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        listing = (output / (partition + '.modules')).read_text().splitlines()
        expected = partition in ('vendor_ramdisk', 'vendor_dlkm')
        if listing.count('hangdetect.ko') != int(expected):
            raise ValueError(f'Hangdetect placement differs for {partition}')
        if expected and listing.count('minidump.ko') != 1:
            raise ValueError(f'Minidump placement differs for {partition}')
    print(f'Verified hangdetect.ko, {len(imports)} versioned imports, minidump ABI and partition placement, SHA-256 {sha}')
    return len(imports)

