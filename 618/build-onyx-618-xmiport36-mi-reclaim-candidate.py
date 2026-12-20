"""Build the existing Onyx stack with an isolated mi_reclaim compile candidate."""

import argparse
import importlib.util
import re
from pathlib import Path
import sys

from apply_mi_reclaim_compile import apply_mi_reclaim_compile


def emit_build_diagnostics(workspace_root, output):
    """Expose the useful part of Kleaf's redirected build.log on CI failure."""
    root = Path(workspace_root)
    logs = sorted(root.rglob('build.log')) if root.exists() else []
    if not logs:
        print('No build.log found below ' + str(root), flush=True)
        return
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    for index, log in enumerate(logs):
        data = log.read_bytes()
        saved = output / ('mi-reclaim-build-%d.log' % index)
        saved.write_bytes(data)
        lines = data.decode('utf-8', errors='replace').splitlines()
        useful = [line for line in lines if re.search(
            r'(error:|fatal error:|FAILED:|undefined reference|undeclared|incompatible|No such file|not declared)',
            line, re.IGNORECASE)]
        print('Build log:', log, 'bytes=', len(data), 'diagnostic_lines=', len(useful), flush=True)
        for line in useful[-160:]:
            print(line, flush=True)
        if not useful:
            for line in lines[-80:]:
                print(line, flush=True)


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-mi-mempool.py')
    spec = importlib.util.spec_from_file_location('mi_mempool_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    original_apply = base.apply_mi_mempool

    def stage(source):
        original_apply(source)
        receipt = apply_mi_reclaim_compile(source)
        Path(source, 'port', 'mi-reclaim-compile-candidate.json').write_text(
            __import__('json').dumps(receipt, indent=2) + '\n',
            encoding='utf-8',
        )

    base.apply_mi_mempool = stage
    try:
        base.main()
    except Exception as error:
        output = None
        workspace = None
        for index, value in enumerate(sys.argv):
            if value == '--output' and index + 1 < len(sys.argv):
                output = Path(sys.argv[index + 1]).resolve()
            if value == '--workspace' and index + 1 < len(sys.argv):
                workspace = Path(sys.argv[index + 1]).resolve()
        if workspace is not None and output is not None:
            emit_build_diagnostics(workspace, output)
        if output is None:
            raise
        modules = list(output.rglob('mi_reclaim.ko')) if output.exists() else []
        provider = list(output.rglob('xr_qi.ko')) if output.exists() else []
        if not modules or not provider:
            raise
        (output / 'mi-reclaim-compile-candidate-finished.txt').write_text(
            'The base ROM verifier stopped after the isolated candidate was built.\n'
            + repr(error) + '\n',
            encoding='utf-8',
        )
        print('Base verifier stopped after candidate artifacts were produced:', repr(error), flush=True)


if __name__ == '__main__':
    main()
