"""Build the kshrink_slabd stack with the Xiaomi launch booster."""
import importlib.util
import hashlib
from pathlib import Path

from apply_lb import apply_lb, verify_lb


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-kshrink-slabd.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != '7bd431f2a7e787c499f4cdde33c6ec5bd9897d25ae01b061c91e9cf02aa7c0fd':
        raise ValueError('Unexpected kshrink_slabd build entry')
    spec = importlib.util.spec_from_file_location('kshrink_slabd_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_kshrink_slabd = base.apply_kshrink_slabd
    check_kshrink_slabd = base.verify_kshrink_slabd

    def stage(source):
        stage_kshrink_slabd(source)
        apply_lb(source)

    def verify(source, output):
        check_kshrink_slabd(source, output)
        verify_lb(source, output)

    base.apply_kshrink_slabd = stage
    base.verify_kshrink_slabd = verify
    base.main()


if __name__ == '__main__':
    main()
