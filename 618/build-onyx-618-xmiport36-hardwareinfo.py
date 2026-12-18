"""Build the hangdetect stack with the hardwareinfo compatibility module."""
import importlib.util
import hashlib
from pathlib import Path

from apply_hardwareinfo import apply_hardwareinfo, verify_hardwareinfo


def main():
    path = Path(__file__).with_name('build-onyx-618-xmiport36-hangdetect.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != 'eaf866af3f739ccc3ba4c54745bb86c731198c414601af19d8abe692d4543742':
        raise ValueError('Unexpected hangdetect build entry')
    spec = importlib.util.spec_from_file_location('hangdetect_build', path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    stage_hangdetect = base.apply_hangdetect
    check_hangdetect = base.verify_hangdetect

    def stage(source):
        stage_hangdetect(source)
        apply_hardwareinfo(source)

    def verify(source, output):
        check_hangdetect(source, output)
        verify_hardwareinfo(source, output)

    base.apply_hangdetect = stage
    base.verify_hangdetect = verify
    base.main()


if __name__ == '__main__':
    main()
