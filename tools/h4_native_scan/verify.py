"""Independent Linux R4p preflight. Run with a trusted python -I -S -B.

Run from an unmodified, separately reviewed checkout. Never import the
installed application, unmarshal cached code, or load the candidate library.
The inventory and its approval digest must come from separate trust domains.
"""

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from importlib.util import cache_from_source
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLAGS = (
    "-O3",
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-fPIC",
    "-shared",
    "-pthread",
    "-Wl,-z,defs,-z,relro,-z,now",
)
PACKAGE = "vllm_hust_ext"
BINDING = b"_NATIVE_SCAN: tuple[str, str] | None = None"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def regular(path):
    require(
        path.is_absolute() and path.resolve(strict=True) == path and path.is_file(),
        "expected canonical regular file",
    )
    return path.read_bytes()


def inventory(root):
    require(root.is_dir() and root.resolve(strict=True) == root, "invalid site")
    result = {}

    # Do not silently suppress inaccessible directories.
    def visit(directory):
        for member in directory.iterdir():
            require(not member.is_symlink(), "linked site member")
            if member.is_dir():
                visit(member)
            else:
                result[member.relative_to(root).as_posix()] = sha(regular(member))

    visit(root)
    return result


def check_caches(root, files):
    expected = {}
    for name in files:
        if name.endswith(".py"):
            path = root / name
            cache = Path(cache_from_source(str(path)))
            expected[cache.relative_to(root).as_posix()] = path
    require(
        expected and expected.keys() == {k for k in files if k.endswith(".pyc")},
        "missing or unexpected bytecode",
    )
    with tempfile.TemporaryDirectory() as tmp:
        # Keep compiler intern state isolated from the verifier and never
        # import or deserialize a candidate pyc. Preserve every co_filename.
        for src in expected.values():
            dest = Path(tmp) / src.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(regular(src))
        # CPython 3.10 marshals frozensets in hash-dependent order. -I
        # ignores PYTHONHASHSEED. Use a clean environment and remove cwd
        # before importing compileall on that interpreter only.
        legacy = sys.version_info[:2] == (3, 10)
        command = (
            [
                "-S",
                "-B",
                "-c",
                "import sys; del sys.path[0]; import compileall; "
                "sys.exit(not compileall.main())",
            ]
            if legacy
            else ["-I", "-S", "-B", "-m", "compileall"]
        )
        subprocess.run(
            [
                sys.executable,
                *command,
                "-q",
                "--invalidation-mode",
                "checked-hash",
                "-s",
                tmp,
                "-p",
                str(root),
                tmp,
            ],
            env={"PYTHONHASHSEED": "0"} if legacy else None,
            check=True,
            timeout=120,
        )
        for name in expected:
            require(
                sha((Path(tmp) / name).read_bytes()) == files[name],
                "recompiled bytecode differs",
            )
    return len(expected)


def verify_wheel(raw, files, library, digest):
    src = ROOT / "src"
    expected = {
        p.relative_to(src).as_posix(): regular(p) for p in (src / PACKAGE).rglob("*.py")
    }
    key = PACKAGE + "/capability_declaration.py"
    require(expected[key].count(BINDING) == 1, "expected unbound reviewed checkout")
    setting = BINDING[:-4] + ascii((str(library), digest)).encode("ascii")
    expected[key] = expected[key].replace(BINDING, setting)
    installed = {k for k in files if k.startswith(PACKAGE + "/") and k.endswith(".py")}
    require(installed == expected.keys(), "installed Manager module set differs")
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        names = wheel.namelist()
        records = [n for n in names if n.endswith(".dist-info/RECORD")]
        require(len(records) == 1 and len(names) == len(set(names)), "ambiguous wheel")
        require(
            {n for n in names if n.endswith(".py")} == expected.keys(),
            "wheel source set differs",
        )
        rows = list(
            csv.reader(io.StringIO(wheel.read(records[0]).decode()), strict=True)
        )
        require(
            len(rows) == len(names) and {r[0] for r in rows} == set(names),
            "wheel RECORD member set differs",
        )
        for name, encoded, size in rows:
            if name == records[0]:
                require(not encoded and not size, "invalid self record")
                continue
            content = wheel.read(name)
            h = hashlib.sha256(content).digest()
            record = "sha256=" + base64.urlsafe_b64encode(h).rstrip(b"=").decode()
            require(
                encoded == record and size == str(len(content)), "wheel RECORD differs"
            )
            require(files.get(name) == h.hex(), "installed wheel payload differs")
            if name in expected:
                require(expected[name] == content, "wheel differs from reviewed source")
    return len(expected)


def rebuild(compiler, library):
    source = Path(__file__).resolve().with_name("scan.c")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "rebuilt.so"
        subprocess.run(
            [
                str(compiler),
                *FLAGS,
                "-o",
                str(target),
                str(source),
                "-l:libcrypto.so.3",
            ],
            check=True,
            timeout=60,
        )
        require(target.read_bytes() == library, "independent scanner rebuild differs")
    return sha(regular(source))


def observe(args):
    require(
        sys.flags.optimize == 0 and sys.pycache_prefix is None,
        "need default bytecode layout and optimization",
    )
    library = regular(args.library)
    require(not args.library.stat().st_mode & 0o022, "writable scanner")
    compiler_hash = sha(regular(args.compiler))
    source_hash = rebuild(args.compiler, library)
    dependencies = {str(p): sha(regular(p)) for p in args.dependency}
    require(len(dependencies) == len(args.dependency), "duplicate dependency")
    for prefix in ("libcrypto.so.3", "libc.so.6"):
        require(
            sum(p.name == prefix for p in args.dependency) == 1,
            "missing or ambiguous runtime dependency",
        )
    files = inventory(args.site)
    wheel = regular(args.wheel)
    modules = verify_wheel(wheel, files, args.library, sha(library))
    caches = check_caches(args.site, files)
    require(
        files == inventory(args.site) and regular(args.library) == library,
        "installation changed during preflight",
    )
    return {
        "schema": "r4p-installation/v1",
        "interpreter": sys.executable,
        "interpreter_sha256": sha(Path(sys.executable).resolve().read_bytes()),
        "version": sys.version,
        "compiler": str(args.compiler),
        "compiler_sha256": compiler_hash,
        "flags": FLAGS,
        "library": str(args.library),
        "library_sha256": sha(library),
        "source_sha256": source_hash,
        "dependencies": dependencies,
        "loader": {
            key: os.getenv(key)
            for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH")
        },
        "wheel_sha256": sha(wheel),
        "site": str(args.site),
        "installed": files,
        "modules": modules,
        "caches": caches,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("library", "compiler", "site", "wheel"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--dependency", type=Path, action="append", required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--propose", type=Path)
    group.add_argument("--approved", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    require(
        sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "use python -I -S -B",
    )
    if args.approved:
        approved = regular(args.approved)
        require(sha(approved) == args.sha256, "independent approval digest differs")
        pinned = json.loads(approved)
        require(
            pinned["compiler"] == str(args.compiler)
            and pinned["compiler_sha256"] == sha(regular(args.compiler)),
            "unapproved compiler",
        )
    else:
        require(args.sha256 is None, "proposal is not an approval")
    result = observe(args)
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    if args.approved:
        require(raw == approved, "approved inventory differs")
        print("verified", sha(raw))
    else:
        fd = os.open(args.propose, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        print("proposal only", sha(raw))


if __name__ == "__main__":
    main()
