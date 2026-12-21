"""Run the post-build ABI audit for the isolated mi_reclaim candidate."""

import argparse
from pathlib import Path

from apply_mi_reclaim_compile import verify_mi_reclaim_compile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    verify_mi_reclaim_compile(args.source.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
