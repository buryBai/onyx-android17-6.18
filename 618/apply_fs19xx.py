"""Apply and verify the FS19xx DDK overlay for the Onyx X-MiPort 36 build."""

from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import runpy
import subprocess

PATCH = Path(__file__).with_name('onyx-618-xmiport36-fs19xx.patch')
REPLAY = 'patches/9000-xmiport36-fs19xx.patch'
PREFIX = 'qcom/opensource/audio-kernel/asoc/codecs/fs19xx'
STOCK_SHA = '68cbc1d9fb1e193e50b9f8a1edc30410c704b25247668bcb88fba9c9ed72b636'
TARGET = 'fs19xx_dlkm'
MODULE = TARGET + '.ko'
PROVIDERS = {
    'machine_dlkm': {'check_smartpa_type', 'set_smartpa_type'},
    'miev': {'cdev_tevent_add_str', 'cdev_tevent_alloc', 'cdev_tevent_destroy', 'cdev_tevent_write'},
}
SOFTDEP = 'sia91xx_dlkm'
ALIASES = {'foursemi:fs16xx', 'of:N*T*Cfoursemi,fs16xx', 'of:N*T*Cfoursemi,fs16xxC*', 'i2c:fs16xx'}
SOURCES = ('fsm_core.c', 'fs1958.c', 'fsm_i2c.c', 'fsm_firmware.c', 'fsm_codec.c', 'fsm_misc.c')
HEADERS = ('fsm-dev.h', 'fsm_public.h')
BASE_SHA = {
    'catalog.py': '82ebf97456a988f171e603f37972c97c29fd72c76a71b75b15af89de389c1816',
    'components.json': '9861bf4a6ca0e3c1871b8ccf8e9507dd6baf9763d6c308da61e36f3de36e37a1',
    'modules.json': '6f9b2ac17749fd9c160d900251e2ab29560c3cd2c455dd0857cbfabf9b68d33c',
    'module-source-hashes.json': '2d497ee7aab6c92b12d3c6a045fe82724be18cd394a6038fe4b0de3766f02080',
    'stage.py': '17078983459824b041f4e2d65668bfa1bd1f2c78e53561ccc6301a6fbd503bd3',
    'generate_imports.py': '12f3d9d474efae0b1db5d838aebc74369ae5ce941cf520a3e735af2b6c0014a5',
}


def digest(data):
    return sha256(data).hexdigest()


def json_bytes(data):
    return (json.dumps(data, indent=2) + '\n').encode()


def module_recipe():
    return {
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': TARGET,
        'attrs': {
            'srcs': [f'{PREFIX}/{name}' for name in (*SOURCES, *HEADERS)] + [
                'qcom/opensource/audio-kernel/config/sunautoconf.h',
            ],
            'out': MODULE,
            'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig',
            'deps': [':audio_amplifier_headers', ':machine_dlkm', ':miev'],
            'copts': ['-include', '$(location qcom/opensource/audio-kernel/config/sunautoconf.h)'],
            'visibility': ['//visibility:public'],
        },
    }


def apply_fs19xx(source, expected_hash):
    """Apply the reviewed source additions to the checked-in and staged module trees."""
    source = Path(source).resolve()
    port, snapshot = source / 'port', source / 'modules'
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('FS19xx overlay digest mismatch')
    replay = port / REPLAY
    if not replay.parent.is_dir() or replay.parent.is_symlink() or replay.exists() or replay.is_symlink():
        raise ValueError('Unexpected FS19xx replay destination')
    for name, expected in BASE_SHA.items():
        path = port / name
        if path.is_symlink() or digest(path.read_bytes()) != expected:
            raise ValueError('FS19xx port preimage differs from verified baseline: ' + name)

    catalog = runpy.run_path(str(port / 'catalog.py'))
    data = catalog['load_catalog'](port / 'components.json')
    original_generated = catalog['generated_files'](data)
    for name, text in original_generated.items():
        path = port / name
        if path.is_symlink() or path.read_bytes() != text.encode():
            raise ValueError('Unexpected catalog projection preimage: ' + name)
    inventory = json.loads((port / 'module-source-hashes.json').read_bytes())
    build = snapshot / 'BUILD.bazel'
    original_build = original_generated['BUILD.bazel'].encode()
    if (not snapshot.is_dir() or snapshot.is_symlink() or build.is_symlink()
            or build.read_bytes() != original_build or inventory['BUILD.bazel'] != digest(original_build)):
        raise ValueError('Unexpected staged BUILD.bazel preimage')
    expected_sources = {f'{PREFIX}/{name}' for name in (*SOURCES, *HEADERS)}
    for name in expected_sources:
        path = snapshot / name
        if name in inventory or path.exists() or path.is_symlink():
            raise ValueError('FS19xx source already exists: ' + name)
    positions = [i for i, component in enumerate(data['components']) if component['name'] == SOFTDEP]
    if len(positions) != 1:
        raise ValueError('SIA91xx catalog provider missing or ambiguous')
    data['components'].insert(positions[0] + 1, module_recipe())
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    if {name for name in generated if generated[name] != original_generated[name]} != {'BUILD.bazel', 'modules.json'}:
        raise ValueError('Unexpected FS19xx catalog projection changes')

    # This patch only creates new sources. generate_imports.py already recognizes
    # --- /dev/null and excludes those paths from the ordinary pinned Git imports.
    git_apply = ['git', '-C', str(source), '-c', 'core.autocrlf=false', 'apply',
                 '--directory=modules', '--whitespace=nowarn']
    summary = subprocess.check_output([*git_apply, '--numstat', '-z', '-'], input=patch)
    changes = {}
    for record in summary.rstrip(b'\0').split(b'\0'):
        added, removed, name = record.decode().split('\t', 2)
        if (not name.startswith('modules/') or name in changes or not added.isdecimal()
                or int(added) <= 0 or removed != '0'):
            raise ValueError('Unexpected FS19xx patch edit: ' + name)
        changes[name] = int(added)
    if set(changes) != {'modules/' + name for name in expected_sources}:
        raise ValueError('Unexpected FS19xx patch file list')
    subprocess.run([*git_apply, '--check', '-'], input=patch, check=True)
    subprocess.run([*git_apply, '-'], input=patch, check=True)

    for name in expected_sources:
        inventory[name] = digest((snapshot / name).read_bytes())
    updated_build = generated['BUILD.bazel'].encode()
    inventory['BUILD.bazel'] = digest(updated_build)
    build.write_bytes(updated_build)
    (port / 'components.json').write_bytes(json_bytes(data))
    (port / 'module-source-hashes.json').write_bytes(json_bytes(dict(sorted(inventory.items()))))
    for name in ('BUILD.bazel', 'modules.json'):
        (port / name).write_bytes(generated[name].encode())
    replay.write_bytes(patch)
    catalog['check_generated'](port, data)


def read_symvers(path):
    records = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        crc, name, module, export_type, *_ = line.split()
        entry = (int(crc, 16), module, export_type)
        if name in records and records[name] != entry:
            raise ValueError('Conflicting FS19xx symbol providers: ' + name)
        records[name] = entry
    return records


def provider_name(entry):
    return PurePosixPath(entry[1]).name.removesuffix('.ko')


def verify_fs19xx_abi(imports, core, providers, exports):
    """Verify each CRC and the two required provider-specific import groups."""
    if set(providers) != set(PROVIDERS):
        raise ValueError('Incomplete FS19xx dependency symvers inventory')
    required_core = {'module_layout', 'snd_soc_register_component', 'snd_soc_unregister_component_by_driver'}
    if not required_core <= imports.keys() or any(
            name not in core or provider_name(core[name]) != 'vmlinux' for name in required_core):
        raise ValueError('FS19xx is missing its GKI module or ASoC imports')
    known = dict(core)
    for provider, required in PROVIDERS.items():
        table = providers[provider]
        for name, entry in table.items():
            if provider_name(entry) != provider or name in known:
                raise ValueError('Conflicting FS19xx provider export: ' + name)
            known[name] = entry
        matched = set(imports) & set(table)
        if matched != required or any(table[name][2] != 'EXPORT_SYMBOL_GPL' for name in required):
            raise ValueError(f'Unexpected FS19xx imports from {provider}: {sorted(matched)}')
    export = exports.get('fsm_get_config')
    if (not export or export[0] == 0 or provider_name(export) != TARGET
            or export[2] != 'EXPORT_SYMBOL'):
        raise ValueError('Missing FS19xx fsm_get_config export')
    for name, crc in imports.items():
        if name not in known or known[name][0] != crc:
            raise ValueError('Missing or CRC-mismatched FS19xx import: ' + name)
    return len(imports)


def verify_fs19xx(source, output, *, artifact=None):
    """Check FS19xx from the same raw build and export receipts after ROM build."""
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    raw = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    raw_report = (raw / 'report.json').read_bytes()
    manifest_sha = digest((source / 'port/module-source-hashes.json').read_bytes())
    if (receipt['artifact_report_sha256'] != digest(raw_report)
            or receipt['source']['module_manifest'] != manifest_sha):
        raise ValueError('FS19xx build receipt does not match the raw artifact or source')
    report = json.loads(raw_report)

    def checked_raw(relative):
        path = raw / relative
        if report['sha256'].get(relative) != digest(path.read_bytes()):
            raise ValueError('FS19xx raw artifact digest differs: ' + relative)
        return path

    release = (output / 'kernel.release').read_text().strip()
    raw_variant, exported_variant = report['variant'], receipt['variant']
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release or raw_variant != exported_variant
            or not isinstance(raw_variant, dict) or raw_variant.get('id') != 'balanced'):
        raise ValueError('FS19xx artifact is not the Onyx balanced 6.18.66 build')
    raw_manifest = checked_raw('inputs/module-source-hashes.json')
    staged_manifest = checked_raw('inputs/staged-files.json')
    raw_manifest_bytes = raw_manifest.read_bytes()
    if (digest(raw_manifest_bytes) != manifest_sha
            or json.loads(staged_manifest.read_bytes()) != json.loads(raw_manifest_bytes)):
        raise ValueError('FS19xx raw build used a different staged source inventory')
    raw_replay = checked_raw('inputs/' + REPLAY)
    if raw_replay.read_bytes() != (source / 'port' / REPLAY).read_bytes():
        raise ValueError('FS19xx raw build used a different source patch')
    config = set(checked_raw(f'platform/{TARGET}.config').read_text().splitlines())
    required_config = {'CONFIG_MODVERSIONS=y', 'CONFIG_MIEV=m', 'CONFIG_I2C=y', 'CONFIG_OF=y',
                       'CONFIG_GPIOLIB=y', 'CONFIG_REGULATOR=y', 'CONFIG_SND_SOC=y', 'CONFIG_FW_LOADER=y'}
    if not required_config <= config:
        raise ValueError('FS19xx target configuration is missing: ' + ', '.join(sorted(required_config - config)))

    module = output / MODULE
    data = module.read_bytes()
    sha = digest(data)
    if (sha == STOCK_SHA or data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\xb7\x00'
            or receipt['sha256'].get(MODULE) != sha
            or report['sha256'].get(f'platform/{MODULE}') != sha
            or digest(checked_raw(f'platform/{MODULE}').read_bytes()) != sha):
        raise ValueError('FS19xx module is not the rebuilt ARM64 artifact recorded in both receipts')
    for partition in ('vendor_dlkm', 'vendor_ramdisk', 'system_dlkm'):
        file = partition + '.modules'
        raw_list = (output / file).read_bytes()
        if receipt['sha256'].get(file) != digest(raw_list):
            raise ValueError('FS19xx partition list digest differs: ' + partition)
        names = raw_list.decode().splitlines()
        count = 0 if partition == 'system_dlkm' else 1
        if names.count(MODULE) != count:
            raise ValueError('FS19xx module partition placement differs: ' + partition)
        if count and any(provider + '.ko' not in names for provider in (*PROVIDERS, SOFTDEP)):
            raise ValueError('FS19xx partition is missing a hard or soft dependency: ' + partition)

    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    sections = parser['elf_sections'](module)
    modinfo = {}
    for item in sections['.modinfo'].split(b'\0'):
        if item:
            key, value = item.decode().split('=', 1)
            modinfo.setdefault(key, []).append(value)
    vermagic = modinfo['vermagic'][0].split()
    if (not vermagic or vermagic[0] != release or not {'modversions', 'aarch64'} <= set(vermagic)
            or modinfo.get('name') != [TARGET] or modinfo.get('version') != ['v4.0.7']
            or modinfo.get('license') != ['GPL'] or modinfo.get('built_with') != ['DDK']
            or len(modinfo.get('alias', [])) != len(ALIASES) or set(modinfo['alias']) != ALIASES
            or modinfo.get('softdep') != ['pre: ' + SOFTDEP]
            or len(modinfo.get('depends', [])) != 1 or set(modinfo['depends'][0].split(',')) != set(PROVIDERS)
            or b'fsm_get_config' not in sections.get('__ksymtab_strings', b'').split(b'\0')):
        raise ValueError('FS19xx module metadata or export differs from the expected DDK contract')

    def symvers(target):
        return read_symvers(checked_raw(f'platform/{target}_Module.symvers'))

    core_path = checked_raw('gki/kernel_aarch64_Module.symvers')
    if digest(core_path.read_bytes()) != digest((output / 'Module.symvers').read_bytes()):
        raise ValueError('FS19xx core symvers do not match the exported GKI')
    imports = parser['versioned_imports'](module)
    count = verify_fs19xx_abi(imports, read_symvers(core_path), {p: symvers(p) for p in PROVIDERS}, symvers(TARGET))
    admission = report['core_import_admission_validation']
    if admission['status'] != 'PASS' or admission['vendor_module_sha256'].get(MODULE) != sha:
        raise ValueError('FS19xx is missing the build-time GKI vendor export admission check')
    print(f'Verified {MODULE}: {count} matching versioned imports, four aliases, and SIA91xx softdep.', flush=True)
    return count
