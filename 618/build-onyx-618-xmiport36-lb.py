"""Build the reviewed Onyx stack with the Xiaomi launch booster module."""

import argparse
from pathlib import Path
import runpy
import subprocess
import sys

from apply_hangdetect import apply_hangdetect
from apply_hardwareinfo import apply_hardwareinfo
from apply_io_monitor import apply_io_monitor
from apply_kshrink_slabd import apply_kshrink_slabd
from apply_lb import apply_lb, verify_lb


def stage_prior_overlays(source):
    """Replay the reviewed overlay chain without starting an intermediate build."""
    readahead = Path(__file__).with_name('build-onyx-618-xmiport36-readahead.py')
    subprocess.run([sys.executable, str(readahead), str(source)], check=True)
    msc = runpy.run_path(str(Path(__file__).with_name('build-onyx-618-xmiport36-msc06a.py')))
    msc['stage'](source)
    msc['apply_msc06a'](source, '6b85da9febaabb17d54b8767a0029086729af10532b8f29d426f1a6a75c87717')
    apply_hangdetect(source)
    apply_hardwareinfo(source)
    apply_io_monitor(source)
    apply_kshrink_slabd(source)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--memory-mb', type=int, default=12983)
    args = parser.parse_args()
    source = args.source.resolve()
    stage_prior_overlays(source)
    apply_lb(source)
    subprocess.run([
        sys.executable, str(source / 'port/rom/build.py'), '--source', str(source),
        '--workspace', str(args.workspace.resolve()), '--output', str(args.output.resolve()),
        '--variant', 'balanced', '--jobs', str(args.jobs), '--memory-mb', str(args.memory_mb),
    ], check=True)
    verify_lb(source, args.output.resolve())


if __name__ == '__main__':
    main()
