"""Build the hardwareinfo stack with the io_monitor compatibility module."""
import importlib.util
import hashlib
from pathlib import Path

from apply_io_monitor import apply_io_monitor, verify_io_monitor


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-hardwareinfo.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != '4a2e0501ca4757981f5095deb9bea1a437169e111002bb219e42ca21641f0d7d':
        raise ValueError('Unexpected hardwareinfo build entry')
    spec = importlib.util.spec_from_file_location('hardwareinfo_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_hardwareinfo = base.apply_hardwareinfo
    check_hardwareinfo = base.verify_hardwareinfo

    def stage(source):
        stage_hardwareinfo(source)
        apply_io_monitor(source)

    def verify(source, output):
        check_hardwareinfo(source, output)
        verify_io_monitor(source, output)

    base.apply_hardwareinfo = stage
    base.verify_hardwareinfo = verify
    base.main()


if __name__ == '__main__':
    main()
