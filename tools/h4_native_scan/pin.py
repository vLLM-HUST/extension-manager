"""Prepare a disposable CPU candidate checkout before building its wheel."""

import argparse
import hashlib
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    path = args.library
    if (
        not path.is_absolute()
        or path.resolve() != path
        or not path.is_file()
        or path.is_symlink()
        or path.stat().st_mode & 0o022
        or hashlib.sha256(path.read_bytes()).hexdigest() != args.sha256
    ):
        parser.error("expected immutable absolute scanner path and independent sha256")
    source = (
        Path(__file__).resolve().parents[2]
        / "src/vllm_hust_ext/capability_declaration.py"
    )
    raw = source.read_bytes()
    flag = b"_NATIVE_SCAN: tuple[str, str] | None = None"
    if raw.count(flag) != 1:
        parser.error("unexpected source or already configured")
    setting = flag[:-4] + ascii((str(path), args.sha256)).encode("ascii")
    updated = raw.replace(flag, setting)
    compile(updated, str(source), "exec")
    source.write_bytes(updated)
    print(hashlib.sha256(updated).hexdigest())


if __name__ == "__main__":
    main()
