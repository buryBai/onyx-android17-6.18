"""Build the MCA PWM fan stack with the Xiaomi memory pools."""
import importlib.util
import hashlib
from pathlib import Path

from apply_mi_mempool import apply_mi_mempool, verify_mi_mempool


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-mca-pwm-fan.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != 'f77e366d0fad7d5d7df5bd6be0b7b66b65daadff0c6010f05232cc4bf28cc869':
        raise ValueError('Unexpected mca_pwm_fan build entry')
    spec = importlib.util.spec_from_file_location('mca_pwm_fan_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_mca_pwm_fan = base.apply_mca_pwm_fan
    check_mca_pwm_fan = base.verify_mca_pwm_fan

    def stage(source):
        stage_mca_pwm_fan(source)
        apply_mi_mempool(source)

    def verify(source, output):
        check_mca_pwm_fan(source, output)
        verify_mi_mempool(source, output)

    base.apply_mca_pwm_fan = stage
    base.verify_mca_pwm_fan = verify
    base.main()


if __name__ == '__main__':
    main()
