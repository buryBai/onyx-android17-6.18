"""Register and verify the Onyx 6.18 dynamic readahead DDK module."""

import json
from pathlib import Path
import runpy
import subprocess

from apply_fs19xx import digest, json_bytes, provider_name, read_symvers

PATCH = Path(__file__).with_name('onyx-618-xmiport36-readahead.patch')
REPLAY = 'patches/9001-xmiport36-readahead.patch'
SOURCE = 'drivers/soc/xiaomi/readahead/onyx_readahead.c'
TARGET = 'dynamic_readahead'
MODULE = TARGET + '.ko'
BASE_MANIFEST = '492daff21738f1a068417dbd2891f3dd1042438670c148f740faa24ad6c3c6c4'
STOCK_SHA = 'fc16dc12b6266844300cbb52401ae80b473c372af7ecc3d0293cdcfa699a8dab'
HOOKS = {'__tracepoint_android_vh_' + name for name in (
    'ra_tuning_max_page', 'tune_mmap_readaround', 'page_cache_ra_order_bypass', 'should_fault_around',
)}


def apply_dynamic_readahead(source, expected_hash):
    """Apply after FS19xx and let the pinned catalog regenerate its projections."""
    source = Path(source).resolve()
    port, snapshot = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('Dynamic readahead overlay digest mismatch')
    replay, target = port / REPLAY, snapshot / SOURCE
    if (not replay.parent.is_dir() or replay.parent.is_symlink()
            or not snapshot.is_dir() or snapshot.is_symlink()
            or replay.exists() or replay.is_symlink() or target.exists() or target.is_symlink()):
        raise ValueError('Dynamic readahead staging path already exists or is invalid')
    manifest = port / 'module-source-hashes.json'
    preimage = manifest.read_bytes()
    if digest(preimage) != BASE_MANIFEST:
        raise ValueError('Dynamic readahead requires the verified FS19xx v2 source inventory')
    inventory = json.loads(preimage)
    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = catalog['load_catalog'](port / 'components.json')
    original = catalog['generated_files'](data)
    catalog['check_generated'](port, data)
    build = snapshot / 'BUILD.bazel'
    if (SOURCE in inventory or build.is_symlink() or build.read_bytes() != original['BUILD.bazel'].encode()
            or digest(build.read_bytes()) != inventory['BUILD.bazel']):
        raise ValueError('Unexpected dynamic readahead source or BUILD.bazel preimage')

    data['components'].append({
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': TARGET,
        'attrs': {
            'srcs': [SOURCE], 'out': MODULE, 'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig', 'visibility': ['//visibility:public'],
        },
    })
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in original if original[name] != generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected catalog changes from dynamic readahead')

    git_apply = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
                 '--directory=modules', '--whitespace=error-all']
    summary = subprocess.check_output([*git_apply, '--numstat', '-z', '-'], input=patch)
    added, removed, name = summary.rstrip(b'\0').decode().split('\t', 2)
    if not added.isdecimal() or int(added) == 0 or removed != '0' or name != 'modules/' + SOURCE:
        raise ValueError('Unexpected dynamic readahead patch file list')
    subprocess.run([*git_apply, '--check', '-'], input=patch, check=True)
    subprocess.run([*git_apply, '-'], input=patch, check=True)

    inventory[SOURCE] = digest(target.read_bytes())
    build.write_bytes(generated['BUILD.bazel'].encode())
    inventory['BUILD.bazel'] = digest(build.read_bytes())
    (port / 'components.json').write_bytes(json_bytes(data))
    manifest.write_bytes(json_bytes(dict(sorted(inventory.items()))))
    for name in ('BUILD.bazel', 'modules.json'):
        (port / name).write_bytes(generated[name].encode())
    replay.write_bytes(patch)
    catalog['check_generated'](port, data)


def verify_dynamic_readahead(source, output, *, artifact=None):
    """Check raw and ROM receipts, ABI and placement for the rebuilt module."""
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    raw = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    raw_report = (raw / 'report.json').read_bytes()
    report = json.loads(raw_report)
    if receipt['artifact_report_sha256'] != digest(raw_report):
        raise ValueError('Dynamic readahead raw artifact and ROM receipt differ')

    def checked_raw(relative):
        path = raw / relative
        if report['sha256'].get(relative) != digest(path.read_bytes()):
            raise ValueError('Dynamic readahead raw artifact digest differs: ' + relative)
        return path

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('Dynamic readahead requires the Onyx balanced 6.18.66 build')
    manifest = checked_raw('inputs/module-source-hashes.json').read_bytes()
    if (digest(manifest) != receipt['source']['module_manifest']
            or manifest != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(manifest) != json.loads(checked_raw('inputs/staged-files.json').read_bytes())
            or checked_raw('inputs/' + REPLAY).read_bytes() != (source / 'port' / REPLAY).read_bytes()):
        raise ValueError('Dynamic readahead build used different staged sources')

    config = set(checked_raw(f'platform/{TARGET}.config').read_text().splitlines())
    required = {'CONFIG_CGROUPS=y', 'CONFIG_CPUSETS=y', 'CONFIG_TRACEPOINTS=y', 'CONFIG_ANDROID_VENDOR_HOOKS=y',
                'CONFIG_ARM64_4K_PAGES=y', 'CONFIG_MODVERSIONS=y'}
    if not required <= config or 'CONFIG_NUMA=y' in config:
        raise ValueError('Dynamic readahead DDK config differs from the single-node Onyx target')

    module = output / MODULE
    data = module.read_bytes()
    sha = digest(data)
    if (sha == STOCK_SHA or data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\xb7\x00'
            or receipt['sha256'].get(MODULE) != sha or checked_raw(f'platform/{MODULE}').read_bytes() != data):
        raise ValueError('Dynamic readahead is missing or differs from the rebuilt ARM64 module')
    for partition in ('vendor_ramdisk', 'vendor_dlkm', 'system_dlkm'):
        file = partition + '.modules'
        listing = (output / file).read_bytes()
        if (receipt['sha256'].get(file) != digest(listing)
                or listing.decode().splitlines().count(MODULE) != int(partition != 'system_dlkm')):
            raise ValueError('Dynamic readahead module placement differs: ' + partition)

    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    sections = parser['elf_sections'](module)
    modinfo = {}
    for item in sections['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            modinfo.setdefault(key, []).append(value)
    vermagic = modinfo.get('vermagic', [''])[0].split()
    params = {value.split(':', 1)[0] for value in modinfo.get('parm', [])}
    if (not vermagic or vermagic[0] != release or not {'modversions', 'aarch64'} <= set(vermagic)
            or modinfo.get('name') != [TARGET] or modinfo.get('built_with') != ['DDK']
            or modinfo.get('license') != ['GPL'] or modinfo.get('depends') != ['']
            or params != {'enable', 'ra_close_large_folio_enable', 'fault_around'}
            or modinfo.get('alias') or modinfo.get('softdep') or sections.get('__ksymtab')):
        raise ValueError('Dynamic readahead module metadata does not match the DDK contract')

    symvers = checked_raw('gki/kernel_aarch64_Module.symvers')
    if symvers.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('Dynamic readahead raw and exported GKI symvers differ')
    core = read_symvers(symvers)
    imports = parser['versioned_imports'](module)
    if not (HOOKS | {'module_layout'}) <= imports.keys():
        raise ValueError('Dynamic readahead is missing a tracepoint or module_layout import')
    for name, crc in imports.items():
        if name not in core or core[name][0] != crc or provider_name(core[name]) != 'vmlinux':
            raise ValueError('Dynamic readahead GKI import is missing or differs: ' + name)
    admission = report['core_import_admission_validation']
    if admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(MODULE) != sha:
        raise ValueError('Dynamic readahead is missing the build-time GKI export admission check')
    print(f'Verified {MODULE}: {len(imports)} matching GKI imports and all four Android vendor hooks.', flush=True)
    return len(imports)
