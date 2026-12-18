"""Build the io_monitor stack with the kshrink_slabd compatibility module."""
import importlib.util
import hashlib
from pathlib import Path

from apply_kshrink_slabd import apply_kshrink_slabd, verify_kshrink_slabd


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-io-monitor.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != '1179f8924bde8b7ac41718793eb7624a158759a6e0aaad1f95379a214deb473c':
        raise ValueError('Unexpected io_monitor build entry')
    spec = importlib.util.spec_from_file_location('io_monitor_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_io_monitor = base.apply_io_monitor
    check_io_monitor = base.verify_io_monitor

    def stage(source):
        stage_io_monitor(source)
        apply_kshrink_slabd(source)

    def verify(source, output):
        check_io_monitor(source, output)
        verify_kshrink_slabd(source, output)

    base.apply_io_monitor = stage
    base.verify_io_monitor = verify
    base.main()


if __name__ == '__main__':
    main()
