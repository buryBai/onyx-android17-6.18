"""Apply and verify the X-MiPort 36 Binder pressure monitor build overlay."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess

PATCH = Path(__file__).with_name('onyx-618-xmiport36-dump-binder.patch')
REPLAY = 'patches/hyperos-xmiport36-dump-binder.patch'
OPTION = 'CONFIG_ONYX_XMIPORT36_DUMP_BINDER'
EXISTING = ('drivers/android/Kconfig', 'drivers/android/Makefile',
            'drivers/android/binder.c', 'bazel/modules_private.bzl')
NEW = ('drivers/android/dump_binder.c', 'drivers/android/onyx_binder_budget.h')
KMI_EXPORTS = ('onyx_binder_budget_register', 'onyx_binder_budget_unregister')
KMI_BASE_SHA = '3675a9ed6978ecd6de18616918663120c1e3caca15e16054ee854478a9bbb843'
ROM_BUILD_SHA = '13ed13b831c6a89b903a4acb8c7a954bc8050f7998e8fb504298151ef2bb3b0b'


def digest(data):
    return sha256(data).hexdigest()


def unique_replace(data, old, new):
    if data.count(old) != 1:
        raise ValueError(f'Unexpected pinned source context: {old!r}')
    return data.replace(old, new, 1)


def with_budget_kmi_exports(kmi):
    if digest(kmi) != KMI_BASE_SHA:
        raise ValueError('Binder monitor KMI input differs from the pin')
    anchor = b'  put_ipc_ns\n'
    return unique_replace(kmi, anchor,
                          ''.join(f'  {name}\n' for name in KMI_EXPORTS).encode() + anchor)


def apply_dump_binder(source, expected_hash):
    patch = PATCH.read_bytes()
    if digest(patch) != expected_hash:
        raise ValueError('Binder monitor overlay digest mismatch')
    common = source / 'common'
    port = source / 'port'
    inventory_path = port / 'common-source-hashes.json'
    manifest_path = port / 'features/manifest.json'
    replay = manifest_path.parent / REPLAY
    kmi_path = manifest_path.parent / 'droidspaces-kmi-symbols'
    rom_path = port / 'rom/build.py'
    kmi = with_budget_kmi_exports(kmi_path.read_bytes())
    rom = rom_path.read_bytes()
    if digest(rom) != ROM_BUILD_SHA:
        raise ValueError('Binder monitor ROM packaging input differs from the pin')
    rom = unique_replace(rom, b"    external = {entry['output'] for entry in catalog.vendor_modules()}\n",
                         b"    migrated.add('dump_binder.ko')\n"
                         b"    external = {entry['output'] for entry in catalog.vendor_modules()}\n")
    inventory = json.loads(inventory_path.read_bytes())
    manifest = json.loads(manifest_path.read_bytes())
    if replay.exists() or replay.is_symlink() or OPTION in manifest['configs']:
        raise ValueError('Binder monitor overlay already present')
    for name in EXISTING:
        path = common / name
        if path.is_symlink() or inventory.get(name) != {
                'sha256': digest(path.read_bytes()), 'executable': False}:
            raise ValueError('Unexpected Common preimage: ' + name)
    for name in NEW:
        path = common / name
        if path.exists() or path.is_symlink() or name in inventory:
            raise ValueError('Binder monitor source already exists: ' + name)

    git = ['git', '-C', str(source), '-c', 'core.autocrlf=false', '-c', 'core.eol=lf',
           'apply', '--directory=common', '--whitespace=error-all']
    subprocess.run([*git, '--check', '-'], input=patch, check=True)
    subprocess.run([*git, '-'], input=patch, check=True)
    for name in (*EXISTING, *NEW):
        inventory[name] = {'sha256': digest((common / name).read_bytes()), 'executable': False}
    manifest['configs'][OPTION] = 'm'
    manifest['patch_series'].append({'path': REPLAY, 'sha256': expected_hash})
    replay.write_bytes(patch)
    for path, data in ((inventory_path, inventory), (manifest_path, manifest)):
        path.write_bytes((json.dumps(data, indent=2) + '\n').encode())
    kmi_path.write_bytes(kmi)
    rom_path.write_bytes(rom)


def verify_dump_binder_abi(module, symvers_path, versioned_imports):
    exports = {}
    for line in symvers_path.read_text().splitlines():
        if not line.strip():
            continue
        crc, symbol, provider, export_type, *_ = line.split()
        record = (int(crc, 16), provider, export_type)
        if symbol in exports and exports[symbol] != record:
            raise ValueError('Conflicting symbol providers: ' + symbol)
        exports[symbol] = record

    imported = versioned_imports(module)
    for symbol in KMI_EXPORTS:
        if (symbol not in exports or symbol not in imported
                or exports[symbol][1:] != ('vmlinux', 'EXPORT_SYMBOL_GPL')):
            raise ValueError('Binder monitor KMI export absent: ' + symbol)
    for symbol, crc in imported.items():
        export = exports.get(symbol)
        if not export or export[:2] != (crc, 'vmlinux'):
            raise ValueError('Binder monitor import is not a matching built-in export: ' + symbol)
    return len(imported)


def verify_dump_binder(source, output):
    name = 'dump_binder.ko'
    module = output / name
    data = module.read_bytes()
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    config = set((output / '.config').read_text().splitlines())
    release = (output / 'kernel.release').read_text().strip()

    def listed(partition):
        return name in (output / f'{partition}.modules').read_text().splitlines()

    vermagic = subprocess.check_output(['modinfo', '-F', 'vermagic', str(module)], text=True).split()
    module_name = subprocess.check_output(['modinfo', '-F', 'name', str(module)], text=True).strip()
    depends = subprocess.check_output(['modinfo', '-F', 'depends', str(module)], text=True).strip()
    if (not {'CONFIG_ANDROID_BINDER_IPC=y', 'CONFIG_PROC_FS=y', 'CONFIG_MODVERSIONS=y', OPTION + '=m'} <= config
            or data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\xb7\x00'
            or receipt['sha256'].get(name) != digest(data)
            or not vermagic or vermagic[0] != release or 'modversions' not in vermagic
            or module_name != 'dump_binder' or depends
            or not listed('vendor_dlkm') or not listed('vendor_ramdisk') or listed('system_dlkm')):
        raise ValueError('Binder monitor ELF, config, build receipt or partition placement differs')
    # The pinned build also uses this parser for classic and extended CRCs.
    versioned_imports = runpy.run_path(str(source / 'port/verify_modules.py'))['versioned_imports']
    count = verify_dump_binder_abi(module, output / 'Module.symvers', versioned_imports)
    print(f'Verified {count} Binder monitor imports against the rebuilt GKI', flush=True)
