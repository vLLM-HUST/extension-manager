"""R4p build preflight fixtures. No imports from the candidate site."""

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools/h4_native_scan"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def call(*args):
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", *args],
        text=True,
        capture_output=True,
        timeout=120,
    )


def wheel_for(root, target):
    records = []
    with zipfile.ZipFile(target, "w") as archive:
        for src in sorted((root / "src").rglob("*.py")):
            name = src.relative_to(root / "src").as_posix()
            data = src.read_bytes()
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
            records.append(f"{name},sha256={digest.rstrip(b'=').decode()},{len(data)}")
            archive.writestr(name, data)
        key = "fixture.dist-info/RECORD"
        archive.writestr(key, "\n".join([*records, key + ",,"]) + "\n")


def test_private_cache_has_no_untracked_members(tmp_path):
    from tools.h4_native_scan.verify import check_caches, inventory

    (tmp_path / "module.py").write_bytes(b"value = 1\n")
    with pytest.raises(ValueError, match="missing or unexpected"):
        check_caches(tmp_path, inventory(tmp_path))
    if sys.platform == "linux":
        (tmp_path / "link").symlink_to(tmp_path / "module.py")
        with pytest.raises(ValueError, match="linked site"):
            inventory(tmp_path)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux OpenSSL 3 build")
def test_r4p_build_and_independent_verification(tmp_path):
    compiler = shutil.which("gcc")
    if not compiler:
        pytest.skip("gcc required")
    cc = Path(compiler).resolve()
    deps = []
    for name in ("libcrypto.so.3", "libc.so.6"):
        found = subprocess.check_output([cc, "-print-file-name=" + name], text=True)
        path = Path(found.strip())
        if not path.is_file() or path.resolve().name != name:
            pytest.skip("system OpenSSL 3 and libc required")
        deps.extend(["--dependency", path.resolve()])
    scanner = tmp_path / "scan.so"
    subprocess.run(
        [
            cc,
            "-O3",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            "-pthread",
            "-Wl,-z,defs,-z,relro,-z,now",
            "-o",
            scanner,
            TOOLS / "scan.c",
            "-l:libcrypto.so.3",
        ],
        check=True,
    )
    scanner.chmod(0o555)
    library = scanner.read_bytes()
    stage = tmp_path / "build"
    shutil.copytree(
        ROOT / "src/vllm_hust_ext",
        stage / "src/vllm_hust_ext",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    script = stage / "tools/h4_native_scan/pin.py"
    script.parent.mkdir(parents=True)
    shutil.copyfile(TOOLS / "pin.py", script)
    assert call(script, scanner, "0" * 64).returncode != 0
    assert call(script, scanner, sha(library)).returncode == 0
    assert call(script, scanner, sha(library)).returncode != 0

    site = tmp_path / "site"
    wheel = tmp_path / "fixture.whl"
    wheel_for(stage, wheel)
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(site)
    args = ["--invalidation-mode", "checked-hash", "-q", site]
    if sys.version_info[:2] == (3, 10):
        subprocess.run(
            [sys.executable, "-S", "-B", "-m", "compileall", *args],
            cwd=tmp_path,
            env={"PYTHONHASHSEED": "0"},
            check=True,
            timeout=120,
        )
    else:
        call("-m", "compileall", *args).check_returncode()
    proposal = tmp_path / "proposal"
    cmd = [
        TOOLS / "verify.py",
        "--compiler",
        cc,
        "--library",
        scanner,
        "--site",
        site,
        "--wheel",
        wheel,
        *deps,
    ]
    result = call(*cmd, "--propose", proposal)
    assert result.returncode == 0, result.stderr
    receipt = proposal.read_bytes()
    assert json.loads(receipt)["modules"] == len(list((stage / "src").rglob("*.py")))
    approved = [*cmd, "--approved", proposal, "--sha256", sha(receipt)]
    checked = call(*approved)
    assert checked.returncode == 0, checked.stderr

    def rejects(reason, *argv):
        failure = call(*(argv or approved))
        assert failure.returncode != 0 and reason in failure.stderr, failure.stderr

    rejects("approval digest", *approved[:-1], "f" * 64)
    rejects("unapproved compiler", *approved[:2], scanner, *approved[3:])
    rejects("missing or ambiguous", *cmd[:-2], "--propose", tmp_path / "deps")
    scanner.chmod(0o777)
    rejects("writable scanner")
    scanner.chmod(0o755)
    scanner.write_bytes(library + b"!")
    rejects("scanner rebuild differs")
    scanner.write_bytes(library)
    extra = site / "extra.pyc"
    extra.write_bytes(b"untracked")
    rejects("unexpected bytecode")
    extra.unlink()
    cache = next(site.rglob("*.pyc"))
    original = cache.read_bytes()
    cache.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    rejects("recompiled bytecode differs", *cmd, "--propose", tmp_path / "repin")
    cache.write_bytes(original)
    (site / "extra.txt").write_bytes(b"added")
    rejects("approved inventory differs")
    mod = "vllm_hust_ext/cli.py"
    (site / mod).write_bytes(b"different")
    rejects("installed wheel payload differs")
    (stage / "src" / mod).write_bytes(b"different")
    wheel_for(stage, wheel)
    rejects(
        "wheel differs from reviewed source", *cmd, "--propose", tmp_path / "forged"
    )
