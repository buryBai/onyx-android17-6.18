"""Stage the isolated mi_reclaim 6.18 candidate for compile-only validation."""

import hashlib
import json
from pathlib import Path
import runpy
import urllib.request

from apply_fs19xx import digest, provider_name, read_symvers


UPSTREAM = 'https://raw.githubusercontent.com/klarnet2009/dada-closed-modules/3c6328d3485aa7a630fe39af99f5a7d3e6e4f58e/ported/mi_reclaim/mi_reclaim.c'
UPSTREAM_SHA256 = '0d7781dfff2a2d7e8d0e5ceee2d5ed5230e1d3db161b87a950356d1fc5629c31'
CANDIDATE_SHA256 = '49ace3cc731141a2f9798ebbf48f104c4e426f40161a4bcd207e30d4c2463507'

SOURCE = 'drivers/xiaomi/mi_reclaim/mi_reclaim.c'
STUB_SOURCE = 'drivers/xiaomi/xr_qi_compile_stub/xr_qi_compile_stub.c'
REPLAY = 'patches/9010-xmiport36-mi-reclaim-candidate.patch'
CONFIG = 'CONFIG_ONYX_MI_RECLAIM=m\nCONFIG_ONYX_XR_QI_COMPILE_STUB=m\n'
KCONFIG = r'''

config ONYX_XR_QI_COMPILE_STUB
	tristate "Compile-only xr_qi provider stub"

config ONYX_MI_RECLAIM
	tristate "Xiaomi memory reclaim candidate"
'''
STUB = r'''// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/sched.h>

void kern_qi_set_qos(struct task_struct *task, int qos);
bool is_qos_task(struct task_struct *task);

void kern_qi_set_qos(struct task_struct *task, int qos)
{
}
EXPORT_SYMBOL_GPL(kern_qi_set_qos);

bool is_qos_task(struct task_struct *task)
{
	return false;
}
EXPORT_SYMBOL_GPL(is_qos_task);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Compile-only provider for mi_reclaim candidate");
'''

COMPONENTS = (
    {
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': 'xr_qi_compile_stub',
        'attrs': {
            'srcs': [STUB_SOURCE],
            'out': 'xr_qi.ko',
            'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig',
            'visibility': ['//visibility:public'],
        },
    },
    {
        'kind': 'vendor_ddk',
        'rule': 'ddk_module',
        'name': 'mi_reclaim_compile_candidate',
        'attrs': {
            'srcs': [SOURCE],
            'deps': [':xr_qi_compile_stub'],
            'out': 'mi_reclaim.ko',
            'kconfig': 'Kconfig',
            'defconfig': 'platform_defconfig',
            'visibility': ['//visibility:public'],
        },
    },
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def write_once(path, data):
    if path.exists() and path.read_bytes() == data:
        return
    path.write_bytes(data)


def new_file_patch(path, data):
    """Return a deterministic git-style patch that creates one text file."""
    text = data.decode('utf-8')
    if text and not text.endswith('\n'):
        raise ValueError('candidate source must end with a newline: ' + path)
    lines = text.splitlines(keepends=True)
    header = (
        f'diff --git a/{path} b/{path}\n'
        'new file mode 100644\n'
        '--- /dev/null\n'
        f'+++ b/{path}\n'
        f'@@ -0,0 +1,{len(lines)} @@\n'
    ).encode('utf-8')
    return header + b''.join(b'+' + line.encode('utf-8') for line in lines)


def candidate_source():
    with urllib.request.urlopen(UPSTREAM, timeout=60) as response:
        original = response.read()
    if digest(original) != UPSTREAM_SHA256:
        raise ValueError('mi_reclaim upstream source digest mismatch')
    text = original.decode()
    marker = 'u32 mi_reclaim_stats_flags;\n'
    helper = '''u32 mi_reclaim_stats_flags;

/* The stock 6.6 module stores these flags in android_oem_data1[3]. */
static inline unsigned long *mi_task_flags(struct task_struct *p)
{
	return (unsigned long *)&p->android_oem_data1[3];
}
'''
    if text.count(marker) != 1:
        raise ValueError('mi_reclaim source marker is ambiguous')
    text = text.replace(marker, helper, 1)
    text = text.replace('(unsigned long *)((char *)p + 0xdd8)', 'mi_task_flags(p)')
    text = text.replace('(unsigned long *)((char *)current + 0xdd8)', 'mi_task_flags(current)')
    text = text.replace(
        'try_to_free_mem_cgroup_pages(NULL, 2560, GFP_KERNEL, 2)',
        'try_to_free_mem_cgroup_pages(NULL, 2560, GFP_KERNEL, MEMCG_RECLAIM_MAY_SWAP, NULL)',
    )
    result = text.encode()
    if digest(result) != CANDIDATE_SHA256:
        raise ValueError('mi_reclaim candidate source digest mismatch')
    return result


def apply_mi_reclaim_compile(source):
    source = Path(source).resolve()
    port = source / 'port'
    modules = source / 'modules'
    inventory_path = port / 'module-source-hashes.json'
    data = json.loads((port / 'components.json').read_bytes())
    catalog = runpy.run_path(str(port / 'catalog.py'))
    catalog['check_generated'](port, data)
    names = {item['name'] for item in data['components']}
    if names.intersection({'xr_qi_compile_stub', 'mi_reclaim_compile_candidate'}):
        raise ValueError('mi_reclaim compile candidate is already staged')

    candidate_path = modules / SOURCE
    stub_path = modules / STUB_SOURCE
    replay_path = port / REPLAY
    if candidate_path.exists() or stub_path.exists():
        raise ValueError('mi_reclaim compile candidate source path already exists')
    if replay_path.exists() or replay_path.is_symlink() or not replay_path.parent.is_dir():
        raise ValueError('mi_reclaim replay path already exists or is unsafe')
    candidate_path.parent.mkdir(parents=True)
    stub_path.parent.mkdir(parents=True)
    candidate = candidate_source()
    stub = STUB.encode('utf-8')
    candidate_path.write_bytes(candidate)
    stub_path.write_bytes(stub)
    replay_path.write_bytes(new_file_patch(SOURCE, candidate) +
                            new_file_patch(STUB_SOURCE, stub))

    kconfig = modules / 'Kconfig'
    defconfig = modules / 'platform_defconfig'
    write_once(kconfig, kconfig.read_bytes() + KCONFIG.encode())
    write_once(defconfig, defconfig.read_bytes() + CONFIG.encode())
    port.joinpath('Kconfig').write_bytes(kconfig.read_bytes())
    port.joinpath('platform_defconfig').write_bytes(defconfig.read_bytes())

    data['components'].extend(COMPONENTS)
    catalog['validate_catalog'](data)
    generated = catalog['generated_files'](data)
    build = modules / 'BUILD.bazel'
    build.write_bytes(generated['BUILD.bazel'].encode())
    port.joinpath('BUILD.bazel').write_bytes(generated['BUILD.bazel'].encode())
    port.joinpath('components.json').write_bytes(json_bytes(data))
    port.joinpath('modules.json').write_bytes(generated['modules.json'].encode())

    # Re-read the on-disk catalog and regenerate once more. The pinned stage
    # command validates the projection from the file, so the final bytes must
    # come from that same parser path.
    disk_data = catalog['load_catalog'](port / 'components.json')
    disk_generated = catalog['generated_files'](disk_data)
    build.write_bytes(disk_generated['BUILD.bazel'].encode())
    port.joinpath('BUILD.bazel').write_bytes(disk_generated['BUILD.bazel'].encode())
    port.joinpath('modules.json').write_bytes(disk_generated['modules.json'].encode())

    inventory = json.loads(inventory_path.read_bytes())
    for path in (candidate_path, stub_path, kconfig, defconfig, build):
        inventory[path.relative_to(modules).as_posix()] = digest(path.read_bytes())
    inventory['BUILD.bazel'] = digest(build.read_bytes())
    inventory_path.write_bytes(json_bytes(dict(sorted(inventory.items()))))
    catalog['check_generated'](port, disk_data)
    return {
        'candidate_source_sha256': CANDIDATE_SHA256,
        'stub_source_sha256': digest(stub_path.read_bytes()),
        'candidate': SOURCE,
        'provider': STUB_SOURCE,
        'replay': REPLAY,
        'replay_sha256': digest(replay_path.read_bytes()),
        'load_policy_changed': False,
    }


def verify_mi_reclaim_compile(source, output, *, artifact=None):
    """Audit the isolated modules without admitting either one to a load list."""
    source, output = Path(source), Path(output)
    receipt = json.loads((output / 'onyx-source-build.json').read_bytes())
    raw = Path(artifact) if artifact is not None else Path(receipt['artifact'])
    report_bytes = (raw / 'report.json').read_bytes()
    report = json.loads(report_bytes)

    def checked_raw(relative):
        path = raw / relative
        if report['sha256'].get(relative) != digest(path.read_bytes()):
            raise ValueError('mi_reclaim raw artifact digest differs: ' + relative)
        return path

    release = (output / 'kernel.release').read_text().strip()
    if (not release.startswith('6.18.66-') or report['kernel_release'] != release
            or receipt['kernel_release'] != release
            or report['variant'] != receipt['variant']
            or report['variant'].get('id') != 'balanced'):
        raise ValueError('mi_reclaim requires the Onyx balanced 6.18.66 build')

    manifest = checked_raw('inputs/module-source-hashes.json')
    if (manifest.read_bytes() != (source / 'port/module-source-hashes.json').read_bytes()
            or json.loads(checked_raw('inputs/staged-files.json').read_bytes())
            != json.loads(manifest.read_bytes())):
        raise ValueError('mi_reclaim build used a different staged source inventory')

    candidate_record = json.loads(
        (source / 'port/mi-reclaim-compile-candidate.json').read_bytes())
    if (candidate_record.get('candidate') != SOURCE
            or candidate_record.get('provider') != STUB_SOURCE
            or candidate_record.get('load_policy_changed') is not False):
        raise ValueError('mi_reclaim compile candidate receipt is incomplete')

    parser = runpy.run_path(str(source / 'port/verify_modules.py'))
    modules = {}
    for name in ('mi_reclaim.ko', 'xr_qi.ko'):
        module = output / name
        data = module.read_bytes()
        sha = digest(data)
        if (receipt['sha256'].get(name) != sha
                or report['sha256'].get('platform/' + name) != sha
                or checked_raw('platform/' + name).read_bytes() != data):
            raise ValueError('mi_reclaim candidate module differs from its build receipts: ' + name)
        info = {}
        for item in parser['elf_sections'](module)['.modinfo'].split(b'\0'):
            if item:
                key, value = item.decode().split('=', 1)
                info.setdefault(key, []).append(value)
        magic = info.get('vermagic', [''])[0].split()
        expected_depends = ['xr_qi'] if name == 'mi_reclaim.ko' else ['']
        if (not magic or magic[0] != release or not {'modversions', 'aarch64'} <= set(magic)
                or info.get('name') != [name.removesuffix('.ko')]
                or info.get('license') != ['GPL']
                or info.get('built_with') != ['DDK']
                or info.get('depends') != expected_depends
                or info.get('alias')):
            raise ValueError('Unexpected mi_reclaim candidate metadata: ' + name)
        modules[name] = (module, info, parser['versioned_imports'](module), sha)

    core_path = checked_raw('gki/kernel_aarch64_Module.symvers')
    if core_path.read_bytes() != (output / 'Module.symvers').read_bytes():
        raise ValueError('mi_reclaim GKI symbol inventory differs from the build output')
    core = read_symvers(core_path)

    provider_symbols = {'kern_qi_set_qos', 'is_qos_task'}
    provider_tables = []
    for path in sorted((raw / 'platform').glob('*_Module.symvers')):
        relative = path.relative_to(raw).as_posix()
        try:
            table = read_symvers(checked_raw(relative))
        except ValueError:
            continue
        if provider_symbols <= table.keys():
            provider_tables.append((path, table))
    if len(provider_tables) != 1:
        raise ValueError('Could not identify a unique xr_qi provider symbol inventory')
    provider_path, provider = provider_tables[0]
    if any(provider_name(entry) not in {'xr_qi', 'xr_qi_compile_stub'}
           for entry in provider.values()):
        raise ValueError('xr_qi provider symbol inventory has an unexpected provider name')
    if any(provider[name][2] != 'EXPORT_SYMBOL_GPL' for name in provider_symbols):
        raise ValueError('xr_qi provider exports are not GPL exports')

    known = dict(core)
    for name, entry in provider.items():
        if name in known:
            raise ValueError('xr_qi provider conflicts with a GKI export: ' + name)
        known[name] = entry
    imports = modules['mi_reclaim.ko'][2]
    if not provider_symbols <= imports.keys() or 'module_layout' not in imports:
        raise ValueError('mi_reclaim is missing the xr_qi or module_layout imports')
    for name, crc in imports.items():
        entry = known.get(name)
        if not entry or entry[0] != crc:
            raise ValueError('mi_reclaim import or CRC mismatch: ' + name)

    direct = parser['verify_vendor_core_imports'](
        [modules['mi_reclaim.ko'][0], modules['xr_qi.ko'][0]], checked_raw('gki/vmlinux'))
    if direct['status'] != 'PASS':
        raise ValueError('mi_reclaim direct GKI import admission failed')
    admission = report.get('core_import_admission_validation', {})
    hashes = admission.get('vendor_module_sha256', {})
    if admission.get('status') != 'PASS' or any(hashes.get(name) != values[3] for name, values in modules.items()):
        raise ValueError('mi_reclaim build-time GKI import admission is incomplete')

    rows = {row['module']: row for row in report.get('module_verification', [])}
    if (rows.get('mi_reclaim.ko', {}).get('depends') != 'xr_qi'
            or rows.get('xr_qi.ko', {}).get('depends') != ''):
        raise ValueError('mi_reclaim module verification rows have unexpected dependencies')

    for path in output.glob('*.modules.load*'):
        names = path.read_text().splitlines()
        if 'mi_reclaim.ko' in names or 'xr_qi.ko' in names:
            raise ValueError('Compile-only mi_reclaim candidate entered ' + path.name)
    print('Verified isolated mi_reclaim.ko and xr_qi.ko: metadata, provider CRCs, GKI admission, and no load-list changes.')
