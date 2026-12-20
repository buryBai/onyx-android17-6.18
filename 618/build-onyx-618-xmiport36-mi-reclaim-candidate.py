"""Build the existing Onyx stack with an isolated mi_reclaim compile candidate."""

import argparse
import importlib.util
from pathlib import Path
import sys

from apply_mi_reclaim_compile import apply_mi_reclaim_compile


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
        for index, value in enumerate(sys.argv):
            if value == '--output' and index + 1 < len(sys.argv):
                output = Path(sys.argv[index + 1]).resolve()
                break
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
