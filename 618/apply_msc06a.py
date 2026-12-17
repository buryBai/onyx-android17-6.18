"""Stage and audit the MSC06A GPIO and regulator modules for Onyx 6.18."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-msc06a.patch')
REPLAY = 'patches/9002-xmiport36-msc06a.patch'
BASE_MANIFEST = '2c66c8d3d93e5a22d04dd1aaab728b5acc8d911c74033dd865dfb8e253981b5f'
MODULES = {
    'gpio_tiantong_msc06a': {
        'file': 'gpio-tiantong-msc06a.ko',
        'source': 'drivers/gpio/onyx_tiantong_msc06a.c',
        'aliases': set(),
        'license': 'GPL',
    },
    'wl2868c_msc06a_regulator': {
        'file': 'wl2868c-msc06a-regulator.ko',
        'source': 'drivers/regulator/onyx_wl2868c_msc06a.c',
        'aliases': {'i2c:wl2868c-msc06a-i2c', 'of:N*T*Cwillsemi,wl2868c-msc06a',
                    'of:N*T*Cwillsemi,wl2868c-msc06aC*'},
        'license': 'GPL v2',
    },
}


def apply_msc06a(source, expected_hash):
    source = Path(source).resolve()
    port, snapshot = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('MSC06A patch digest mismatch')
    replay = port / REPLAY
    paths = [snapshot / item['source'] for item in MODULES.values()]
    if (not replay.parent.is_dir() or replay.parent.is_symlink()
            or not snapshot.is_dir() or snapshot.is_symlink()
            or any(path.exists() or path.is_symlink() for path in [replay, *paths])):
        raise ValueError('MSC06A staging path already exists or is invalid')
    inventory_path = port / 'module-source-hashes.json'
    preimage = inventory_path.read_bytes()
    if digest(preimage) != BASE_MANIFEST:
        raise ValueError('MSC06A requires the verified dynamic readahead source inventory')
    inventory = json.loads(preimage)
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = catalog['load_catalog'](port / 'components.json')
    catalog['check_generated'](port, data)
    original = catalog['generated_files'](data)
    build = snapshot / 'BUILD.bazel'
    if build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode():
        raise ValueError('Unexpected MSC06A BUILD.bazel preimage')
    if digest(build.read_bytes()) != inventory['BUILD.bazel']:
        raise ValueError('MSC06A build inventory mismatch')
    for name, item in MODULES.items():
        if item['source'] in inventory:
            raise ValueError('MSC06A source already inventoried')
        data['components'].append({
            'kind': 'vendor_ddk', 'rule': 'ddk_module', 'name': name,
            'attrs': {'srcs': [item['source']], 'out': item['file'],
                      'kconfig': 'Kconfig', 'defconfig': 'platform_defconfig',
                      'visibility': ['//visibility:public']},
        })
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected MSC06A catalog changes')
    command = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
               '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*command, '--numstat', '-z', '-'], input=patch)
    rows = [row.decode().split('\t', 2) for row in summary.split(b'\0') if row]
    if ({row[2] for row in rows} != {'modules/' + item['source'] for item in MODULES.values()}
            or len(rows) != 2 or any(not a.isdecimal() or int(a) == 0 or d != '0' for a, d, _ in rows)):
        raise ValueError('Unexpected MSC06A patch file list')
    subprocess.run([*command, '--check', '-'], input=patch, check=True)
    subprocess.run([*command, '-'], input=patch, check=True)
    for item in MODULES.values():
        inventory[item['source']] = digest((snapshot / item['source']).read_bytes())
    build.write_bytes(generated['BUILD.bazel'].encode())
    inventory['BUILD.bazel'] = digest(build.read_bytes())
    (port / 'components.json').write_bytes(json_bytes(data))
    inventory_path.write_bytes(json_bytes(dict(sorted(inventory.items()))))
    for name in ('BUILD.bazel', 'modules.json'):
        (port / name).write_bytes(generated[name].encode())
    replay.write_bytes(patch)
    catalog['check_generated'](port, data)


def verify_msc06a(source, output, *, artifact=None):
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    raw = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (raw / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    if receipt['artifact_report_sha256'] != digest(report_bytes):
        raise ValueError('MSC06A raw and ROM build receipts differ')

    def checked_raw(name):
        path = raw / name
        if digest(path.read_bytes()) != report['sha256'].get(name):
            raise ValueError('MSC06A raw input digest mismatch for ' + name)
        return path

    manifest = checked_raw('inputs/module-source-hashes.json').read_bytes()
    if (digest(manifest) != receipt['source']['module_manifest']
            or manifest != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(manifest) != json.loads(checked_raw('inputs/staged-files.json').read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() != (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('MSC06A build used different staged sources')
    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    symvers = checked_raw('gki/kernel_aarch64_Module.symvers')
    if symvers.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('MSC06A raw and ROM GKI symbol versions differ')
    exports = read_symvers(symvers)
    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('MSC06A requires the Onyx balanced 6.18.66 build')
    results = {}
    for name, item in MODULES.items():
        required = {'CONFIG_GPIOLIB=y', 'CONFIG_GPIOLIB_LEGACY=y', 'CONFIG_OF=y',
                    'CONFIG_I2C=y', 'CONFIG_REGULATOR=y', 'CONFIG_MODVERSIONS=y'}
        config = set(checked_raw(f'platform/{name}.config').read_text().splitlines())
        if not required <= config:
            raise ValueError('MSC06A DDK config is incomplete for ' + name)
        file = item['file']
        module = output / file
        blob = module.read_bytes()
        module_hash = digest(blob)
        if (blob[:6] != b'\x7fELF\x02\x01' or blob[16:20] != b'\x01\x00\xb7\x00'
                or receipt['sha256'].get(file) != module_hash
                or checked_raw('platform/' + file).read_bytes() != blob):
            raise ValueError('MSC06A module ELF or build receipt differs for ' + file)
        sections = parser['elf_sections'](module)
        info = {}
        for record in sections['.modinfo'].split(b'\0'):
            if record:
                key, value = record.decode().split('=', 1)
                info.setdefault(key, []).append(value)
        magic = info.get('vermagic', [''])[0].split()
        if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
                or info.get('name') != [name] or info.get('built_with') != ['DDK']
                or info.get('license') != [item['license']] or info.get('depends') != ['']
                or set(info.get('alias', [])) != item['aliases'] or info.get('softdep')
                or sections.get('__ksymtab')):
            raise ValueError('MSC06A metadata differs for ' + file)
        imports = parser['versioned_imports'](module)
        if 'module_layout' not in imports:
            raise ValueError('MSC06A lacks the module ABI version')
        for symbol, crc in imports.items():
            if symbol not in exports or exports[symbol][0] != crc or provider_name(exports[symbol]) != 'vmlinux':
                raise ValueError('MSC06A GKI ABI mismatch for ' + symbol)
        admission = report['core_import_admission_validation']
        if admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(file) != module_hash:
            raise ValueError('MSC06A lacks the build-time export admission check')
        for role in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
            listing = (output / (role + '.modules')).read_bytes()
            if (receipt['sha256'].get(role + '.modules') != digest(listing)
                    or listing.decode().splitlines().count(file) != int(role != 'system_dlkm')):
                raise ValueError('MSC06A module placement differs for ' + role)
        results[name] = len(imports)
        print(f'Verified {file} with {len(imports)} GKI imports and matching module aliases.', flush=True)
    return results
