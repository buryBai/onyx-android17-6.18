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


COMPACT_SNAPSHOT_FUNCTION = '''def snapshot(workspace, write=False):
    from contextlib import ExitStack
    port = ROOT / 'port'
    pins = json.loads((port / 'sources.json').read_text())
    common = workspace / 'common'
    revision = subprocess.check_output(['git', '-C', str(common), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != pins['common']['revision']:
        raise ValueError('GKI snapshot input does not match the pinned upstream revision')
    if write:
        raise ValueError('compact snapshot mode does not support --write')
    sys.path.insert(0, str(port))
    from common_fixes import applied
    with tempfile.TemporaryDirectory(prefix='konoha-gki-snapshot-') as temporary:
        root = Path(temporary)
        tree = common
        with ExitStack() as stack:
            stack.enter_context(applied(tree, root / 'patch-receipt'))
            if (port / 'features/manifest.json').is_file():
                import features
                stack.enter_context(features.applied(tree, root / 'feature-receipt'))
            source = hashes(tree)
            destination = ROOT / 'common'
            manifest = port / 'common-source-hashes.json'
            expected = json.loads(manifest.read_text())
            actual_destination = hashes(destination)
            if source != expected or actual_destination != expected:
                def differences(actual):
                    names = sorted(set(actual) | set(expected))
                    return [
                        {
                            'path': name,
                            'actual': actual.get(name),
                            'expected': expected.get(name),
                        }
                        for name in names if actual.get(name) != expected.get(name)
                    ][:80]
                print(json.dumps({
                    'workspace_count': len(source),
                    'destination_count': len(actual_destination),
                    'expected_count': len(expected),
                    'workspace_differences': differences(source),
                    'destination_differences': differences(actual_destination),
                }, indent=2, sort_keys=True), file=sys.stderr)
                raise ValueError('GKI snapshot differs from exact upstream/required-patch replay')
    return {'gki_files_verified': len(source), 'upstream_revision': revision}
'''


def compact_snapshot_common(source):
    """Avoid a second full common-tree extraction on the hosted runner."""
    path = source / 'port/rom/snapshot_common.py'
    original = path.read_text()
    start = original.index('def snapshot(workspace, write=False):')
    end = original.index("\n\nif __name__ == '__main__':", start)
    path.write_text(original[:start] + COMPACT_SNAPSHOT_FUNCTION + original[end:])
    return path, original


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
    snapshot_path, snapshot_original = compact_snapshot_common(source)
    try:
        subprocess.run([
            sys.executable, str(source / 'port/rom/build.py'), '--source', str(source),
            '--workspace', str(args.workspace.resolve()), '--output', str(args.output.resolve()),
            '--variant', 'balanced', '--jobs', str(args.jobs), '--memory-mb', str(args.memory_mb),
        ], check=True)
    finally:
        snapshot_path.write_text(snapshot_original)
    verify_lb(source, args.output.resolve())


if __name__ == '__main__':
    main()
