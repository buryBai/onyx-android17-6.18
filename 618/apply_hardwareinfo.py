"""Stage and verify the Onyx hardwareinfo driver for the 6.18 DDK build."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-hardwareinfo.patch')
REPLAY = 'patches/9004-xmiport36-hardwareinfo.patch'
PATCH_SHA256 = '9cad96e44f5b4957eb740fdf099f9161cf0e2f7b3786dd7073488294d69ee0d5'
BASE_MANIFEST = '6ec729b1dddf632581e9e31e67db297178ae2341af8f28ef681b8af71d6b1c74'
BASE_FILES = {'Kconfig': '396428c0c566b0d0021c03d8da9dad4ddee8fae71e23a834d33d186b1b924a89', 'platform_defconfig': 'f9716cddaa9958bfcb0e7a889e4d4a5750df6ae744d3ce5ae1bb0c41c1838f62'}
SOURCES = ('drivers/xiaomi/hardwareinfo/hardwareinfo.c',)
CONFIG = {'CONFIG_ONYX_HARDWAREINFO=m', 'CONFIG_QCOM_MINIDUMP=m', 'CONFIG_MODVERSIONS=y'}


def apply_hardwareinfo(source):
    source = Path(source).resolve()
    port, modules = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != PATCH_SHA256:
        raise ValueError('Hardwareinfo patch digest mismatch')
    source_patch, _ = patch.split(b'diff --git a/Kconfig ', 1)
    inventory_path = port / 'module-source-hashes.json'
    inventory_bytes = inventory_path.read_bytes()
    if digest(inventory_bytes) != BASE_MANIFEST:
        raise ValueError('Hardwareinfo requires the verified hangdetect module inventory')
    inventory = json.loads(inventory_bytes)
    replay = port / REPLAY
    if (replay.exists() or replay.is_symlink() or not replay.parent.is_dir()
            or replay.parent.is_symlink() or modules.is_symlink()):
        raise ValueError('Unexpected hardwareinfo staging path')
    if any(inventory.get(name) != expected for name, expected in BASE_FILES.items()):
        raise ValueError('Hardwareinfo requires the reviewed Onyx DDK configuration')
    paths = [modules / name for name in SOURCES]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError('Hardwareinfo source staging path already exists')
    for name, expected in BASE_FILES.items():
        if digest((modules / name).read_bytes()) != expected:
            raise ValueError(f'Unexpected hardwareinfo configuration preimage: {name}')
    catalog_path = port / 'components.json'
    catalog_bytes = catalog_path.read_bytes()
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = json.loads(catalog_bytes)
    catalog['check_generated'](port, data)
    if any(component['name'] == 'hardwareinfo' for component in data['components']):
        raise ValueError('Hardwareinfo catalog entry already exists')
    original = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    if (build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode()
            or digest(build.read_bytes()) != inventory.get('BUILD.bazel')):
        raise ValueError('Hardwareinfo BUILD.bazel preimage differs from the inventory')
    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
           '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git, '--numstat', '-z', '-'], input=patch)
    rows = [row.decode().split('\t', 2) for row in summary.split(b'\0') if row]
    changed = {row[2] for row in rows}
    if (changed != {'modules/' + name for name in SOURCES} | {'modules/Kconfig', 'modules/platform_defconfig'}
            or len(rows) != 3):
        raise ValueError('Unexpected hardwareinfo patch file list')
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    data['components'].append({
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': 'hardwareinfo',
        'attrs': {
            'srcs': list(SOURCES),
            'out': 'hardwareinfo.ko',
            'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig',
            'deps': [':minidump', ':minidump_headers'],
            'visibility': ['//visibility:public'],
        },
    })
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected hardwareinfo catalog projection changes')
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


def verify_hardwareinfo(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    report_path = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (report_path / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('Hardwareinfo raw and ROM build receipts differ')

    def checked_raw(name):
        path = report_path / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('Hardwareinfo raw input digest differs for ' + name)
        return path

    module_manifest = checked_raw('inputs/module-source-hashes.json')
    if (digest(module_manifest.read_bytes()) != receipt['source']['module_manifest']
            or module_manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes()) != json.loads(module_manifest.read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() !=
               (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('Hardwareinfo build used different staged sources')

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('Hardwareinfo requires the Onyx balanced 6.18.66 build')
    config = set(checked_raw('platform/hardwareinfo.config').read_text().splitlines())
    if not CONFIG <= config:
        raise ValueError('Hardwareinfo configuration is incomplete')

    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    sha = digest((output / 'hardwareinfo.ko').read_bytes())
    if (receipt['sha256'].get('hardwareinfo.ko') != sha
            or report['sha256'].get('platform/hardwareinfo.ko') != sha
            or checked_raw('platform/hardwareinfo.ko').read_bytes() != (output / 'hardwareinfo.ko').read_bytes()):
        raise ValueError('Hardwareinfo module differs from the raw build receipt')
    sections = parser['elf_sections'](output / 'hardwareinfo.ko')
    info = {}
    for item in sections['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            info.setdefault(key, []).append(value)
    magic = info.get('vermagic', [''])[0].split()
    if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
            or info.get('name') != ['hardwareinfo'] or info.get('license') != ['GPL']
            or info.get('built_with') != ['DDK']
            or info.get('depends') != ['minidump'] or info.get('alias')):
        raise ValueError('Hardwareinfo module metadata or minidump dependency differs')

    components = json.loads(checked_raw('inputs/components.json').read_bytes())
    catalog_item = next((item for item in components['components']
                         if item.get('name') == 'hardwareinfo'), None)
    minidump = next((item for item in components['components']
                     if item.get('name') == 'minidump'), None)
    if (not catalog_item or not minidump
            or catalog_item.get('attrs', {}).get('deps') != [':minidump', ':minidump_headers']):
        raise ValueError('Hardwareinfo DDK catalog dependency on minidump is missing')

    module_rows = {row['module']: row for row in report['module_verification']}
    row = module_rows.get('hardwareinfo.ko')
    if not row or row['sha256'] != sha or row['depends'] != 'minidump' or row['aliases']:
        raise ValueError('Hardwareinfo module ABI verification is missing')

    core_path = checked_raw('gki/kernel_aarch64_Module.symvers')
    provider_path = checked_raw('platform/minidump_Module.symvers')
    if core_path.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Hardwareinfo GKI or minidump provider symbol inventory differs')
    core_exports = read_symvers(core_path)
    provider_exports = read_symvers(provider_path)
    imports = parser['versioned_imports'](output / 'hardwareinfo.ko')
    provider_imports = {name for name in imports if name in provider_exports}
    if provider_imports != {'msm_minidump_add_region', 'msm_minidump_remove_region'} or 'module_layout' not in imports:
        raise ValueError('Hardwareinfo imports unexpected symbols from minidump')
    for symbol, crc in imports.items():
        if symbol in provider_imports:
            entry = provider_exports[symbol]
            if provider_name(entry) != 'minidump' or entry[0] != crc or entry[2] != 'EXPORT_SYMBOL_GPL':
                raise ValueError('Hardwareinfo minidump ABI CRC differs for ' + symbol)
        else:
            expected = core_exports.get(symbol)
            if not expected or expected[0] != crc or provider_name(expected) != 'vmlinux':
                raise ValueError('Hardwareinfo GKI ABI differs for ' + symbol)
    admission = report['core_import_admission_validation']
    if admission['status'] != 'PASS' or admission['vendor_module_sha256'].get('hardwareinfo.ko') != sha:
        raise ValueError('Hardwareinfo lacks the build-time core import admission check')

    load_path = output / 'vendor_dlkm.modules.load'
    if load_path.is_symlink() or not load_path.is_file():
        raise ValueError('Hardwareinfo vendor_dlkm load list is missing or unsafe')
    load_bytes = load_path.read_bytes()
    if digest(load_bytes) != receipt['sha256'].get(load_path.name):
        raise ValueError('Hardwareinfo vendor_dlkm load list differs from the build receipt')
    load_entries = load_bytes.decode().splitlines()
    if load_entries.count('hardwareinfo.ko') > 1 or load_entries.count('minidump.ko') != 1:
        raise ValueError('Hardwareinfo or minidump load entry is duplicated or missing')
    if 'hardwareinfo.ko' not in load_entries:
        minidump_index = load_entries.index('minidump.ko')
        load_entries.insert(minidump_index + 1, 'hardwareinfo.ko')
        load_path.write_text(''.join(name + '\\n' for name in load_entries))
        receipt['sha256'][load_path.name] = digest(load_path.read_bytes())
        (output / 'onyx-source-build.json').write_bytes(json_bytes(receipt))
    if load_entries.index('minidump.ko') >= load_entries.index('hardwareinfo.ko'):
        raise ValueError('Hardwareinfo must load after its minidump provider')

    for partition in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        listing = (output / (partition + '.modules')).read_text().splitlines()
        expected = partition in ('vendor_ramdisk', 'vendor_dlkm')
        if listing.count('hardwareinfo.ko') != int(expected):
            raise ValueError(f'Hardwareinfo placement differs for {partition}')
        if expected and listing.count('minidump.ko') != 1:
            raise ValueError(f'Minidump placement differs for {partition}')
    print(f'Verified hardwareinfo.ko, {len(imports)} versioned imports, minidump ABI and partition placement, SHA-256 {sha}')
    return len(imports)
