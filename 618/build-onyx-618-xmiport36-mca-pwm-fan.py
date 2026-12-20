"""Build the lb stack with the Xiaomi accessory fan."""
import importlib.util
import hashlib
from pathlib import Path

from apply_mca_pwm_fan import apply_mca_pwm_fan, verify_mca_pwm_fan


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-lb.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != 'd310444b329ec706fb64cccc2ccf690342caf9848dd270b13bae2fc9993cc057':
        raise ValueError('Unexpected lb build entry')
    spec = importlib.util.spec_from_file_location('lb_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_lb = base.apply_lb
    check_lb = base.verify_lb

    def stage(source):
        stage_lb(source)
        apply_mca_pwm_fan(source)

    def verify(source, output):
        check_lb(source, output)
        verify_mca_pwm_fan(source, output)

    base.apply_lb = stage
    base.verify_lb = verify
    base.main()


if __name__ == '__main__':
    main()
