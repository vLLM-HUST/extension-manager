"""Experimental offline Host registry declaration. Never a deployment receipt."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import stat
import sys
import zipfile
from collections.abc import Iterator
from importlib import import_module, metadata, util
from pathlib import Path, PurePosixPath
from typing import Any

from .capabilities import DECLARATION, PIN, HostCapabilities, _snapshot
from .config import CapabilityDeclaration

SCHEMA = "h4-experimental-host-capabilities/v1"
REGISTRY = "vllm.plugins.extension_capabilities"


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError("experimental Host declaration: " + reason)


def _encode(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_info(dist: metadata.Distribution, base: Path) -> Path:
    # Distribution.files constructs a PackagePath for every RECORD row and
    # may stat each file. We only need one row before hashing the entire tree.
    record = dist.read_text("RECORD")
    if not record:
        raise ValueError("missing wheel RECORD")
    try:
        entries = [
            row[0]
            for row in csv.reader(io.StringIO(record), strict=True)
            if row and row[0].endswith(".dist-info/METADATA")
        ]
    except csv.Error as exc:
        raise ValueError("malformed wheel RECORD") from exc
    _require(len(entries) == 1, "ambiguous or missing wheel RECORD")
    parts = entries[0].split("/")
    _require(len(parts) == 2 and "\\" not in entries[0], "metadata root")
    info = Path(str(dist.locate_file(entries[0]))).parent
    _require(info.parent == base and info.name.endswith(".dist-info"), "metadata root")
    _require(
        not info.is_symlink() and (info / "METADATA").is_file(), "missing metadata"
    )
    _require(
        not (info / "METADATA").is_symlink()
        and (info / "METADATA").read_text(encoding="utf-8")
        == dist.read_text("METADATA"),
        "metadata differs from active distribution",
    )
    return info


_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


# Only a reviewed platform build may pin an accelerator. Never load a
# library selected by a declaration, environment or extension config.
_NATIVE_SCAN: tuple[str, str] | None = None


def _members(directory: Path, prefix: str) -> Iterator[tuple[str, str]]:
    with os.scandir(directory) as entries:
        for entry in entries:
            key = prefix + "/" + entry.name
            _require(not entry.is_symlink(), "linked package member")
            if entry.is_dir(follow_symlinks=False):
                if entry.name != "__pycache__":
                    yield from _members(Path(entry.path), key)
                continue
            _require(entry.is_file(follow_symlinks=False), "invalid installed file")
            yield key, entry.path


def _native_scan(
    binding: tuple[str, str], members: list[tuple[str, str]], payload: dict[str, str]
) -> None:
    import ctypes as c

    # Same immutable installation requirement as Manager and libcrypto.
    name, digest = binding
    path = Path(name)
    _require(
        path.is_absolute()
        and path.resolve() == path
        and path.is_file()
        and not path.is_symlink()
        and _sha(path.read_bytes()) == digest,
        "native scanner binding",
    )
    fn = c.CDLL(str(path)).hash_batch
    fn.argtypes = [c.c_size_t, c.POINTER(c.c_char_p), c.c_void_p, c.c_uint]
    fn.restype = c.c_int
    count = len(members)
    paths = (c.c_char_p * count)(*(os.fsencode(item[1]) for item in members))
    out = c.create_string_buffer(count * 32)
    error = fn(count, paths, out, 8)
    if error:
        raise OSError(error, os.strerror(error))
    raw = out.raw
    for i, (key, _) in enumerate(members):
        payload[key] = raw[i * 32 : i * 32 + 32].hex()


def _scan(directory: Path, prefix: str, payload: dict[str, str]) -> None:
    if _NATIVE_SCAN is not None:
        _native_scan(_NATIVE_SCAN, list(_members(directory, prefix)), payload)
        return
    for key, name in _members(directory, prefix):
        fd = os.open(name, _READ_FLAGS)
        try:
            _require(stat.S_ISREG(os.fstat(fd).st_mode), "invalid installed file")
            hasher = hashlib.sha256()
            while chunk := os.read(fd, 256 * 1024):
                hasher.update(chunk)
            payload[key] = hasher.hexdigest()
        finally:
            os.close(fd)


def _installation() -> tuple[dict[str, Any], dict[str, str]]:
    # find_spec on a dotted name would itself import the heavy vllm package.
    spec = util.find_spec("vllm")
    if spec is None or not spec.origin:
        raise ValueError("vllm package unavailable")
    dist = metadata.distribution("vllm")
    base = Path(str(dist.locate_file(""))).resolve()
    package = base / "vllm"
    _require(Path(spec.origin) == package / "__init__.py", "Host import shadowed")
    info = _record_info(dist, base)
    payload: dict[str, str] = {}
    for root in (package, info):
        _require(root.is_dir() and not root.is_symlink(), "invalid installation root")
        _scan(root, root.name, payload)
    _require("vllm/plugins/extension_capabilities.py" in payload, "missing registry")
    identity = {
        "python": sys.executable,
        "python_sha256": _sha(Path(sys.executable).read_bytes()),
        "version": sys.version,
        "platform": sys.platform,
        "host_root": str(base),
        "distribution_version": dist.version,
        "dist_info": info.name,
        "file_count": len(payload),
        "installed_sha256": _sha(_encode(payload)),
        "environment_sha256": _sha(
            _encode(
                {
                    k: os.getenv(k)
                    for k in (
                        "PYTHONPATH",
                        "LD_LIBRARY_PATH",
                        "LD_PRELOAD",
                        "ASCEND_RT_VISIBLE_DEVICES",
                        "ASCEND_VISIBLE_DEVICES",
                        "CUDA_VISIBLE_DEVICES",
                        "VLLM_TARGET_DEVICE",
                        "VLLM_PLUGINS",
                        "VLLM_USE_V1",
                    )
                }
            )
        ),
    }
    return identity, payload


def _verify_wheel(raw: bytes, payload: dict[str, str]) -> None:
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            path = PurePosixPath(member.filename)
            _require(not path.is_absolute() and ".." not in path.parts, "wheel path")
            if path.parts[0].endswith(".data"):
                _require(
                    len(path.parts) > 2 and path.parts[1] in ("platlib", "purelib"),
                    "wheel layout",
                )
                path = PurePosixPath(*path.parts[2:])
            name = str(path)
            if name.endswith(".dist-info/RECORD"):
                continue
            _require(
                name not in seen and payload.get(name) == _sha(archive.read(member)),
                f"wheel member differs: {name}",
            )
            seen.add(name)
    _require(
        "vllm/__init__.py" in seen
        and "vllm/plugins/extension_capabilities.py" in seen
        and any(name.endswith(".dist-info/METADATA") for name in seen),
        "incomplete Host wheel",
    )
    _require(
        all(name in seen for name in payload if name.startswith("vllm/")),
        "unrecorded Host package file",
    )


def generate(wheel: Path, digest: str, revision: str) -> bytes:
    _require(
        DECLARATION not in os.environ and PIN not in os.environ,
        "unset experiment variables before generation",
    )
    _require("vllm" not in sys.modules, "use a fresh interpreter")
    _require(bool(re.fullmatch("[0-9a-f]{40}", revision)), "invalid Host revision")
    raw = wheel.read_bytes()
    _require(_sha(raw) == digest, "wheel digest")
    identity, payload = _installation()
    tag = re.search(r"[.+]g([0-9a-f]{7,40})(?:[.]|$)", identity["distribution_version"])
    _require(tag is not None and revision.startswith(tag.group(1)), "Host revision tag")
    _verify_wheel(raw, payload)
    module = import_module(REGISTRY)
    _require(
        module.__file__
        == str(Path(identity["host_root"]) / "vllm/plugins/extension_capabilities.py"),
        "registry origin",
    )
    snapshot = module.get_extension_capabilities()
    parsed = _snapshot(snapshot)
    _require(parsed.host_api_version is not None, "invalid live registry")
    after, _ = _installation()
    # The live Host may initialize environment variables on import. Pin the
    # pre-import launch environment and recheck the actual installation bytes.
    _require(
        after["installed_sha256"] == identity["installed_sha256"]
        and after["host_root"] == identity["host_root"],
        "installation changed while reading registry",
    )
    snapshot = {
        "schema_version": snapshot["schema_version"],
        "host_api_version": parsed.host_api_version,
        "protocols": parsed.protocol_versions,
    }
    return (
        _encode(
            dict(
                schema=SCHEMA,
                installation=identity,
                host_revision=revision,
                wheel_sha256=digest,
                registry=snapshot,
            )
        )
        + b"\n"
    )


def load_declaration(binding: CapabilityDeclaration | None = None) -> HostCapabilities:
    filename = os.getenv(DECLARATION, "")
    pin = os.getenv(PIN, "")
    if binding is not None:
        if DECLARATION in os.environ or PIN in os.environ:
            _require(
                (filename, pin) == (binding.path, binding.sha256),
                "environment conflicts with Manager capability_declaration",
            )
        filename, pin = binding.path, binding.sha256
    path = Path(filename)
    _require(
        path.is_absolute()
        and path.is_file()
        and not path.is_symlink()
        and path.resolve() == path,
        "missing or noncanonical path",
    )
    raw = path.read_bytes()
    _require(_sha(raw) == pin, "declaration digest")
    doc = json.loads(raw)
    _require(
        isinstance(doc, dict)
        and set(doc)
        == {"schema", "installation", "host_revision", "wheel_sha256", "registry"}
        and doc["schema"] == SCHEMA
        and _encode(doc) + b"\n" == raw
        and isinstance(doc["host_revision"], str)
        and isinstance(doc["wheel_sha256"], str)
        and bool(re.fullmatch("[0-9a-f]{40}", doc["host_revision"]))
        and bool(re.fullmatch("[0-9a-f]{64}", doc["wheel_sha256"])),
        "declaration format",
    )
    _require(
        _installation()[0] == doc["installation"],
        "Host installation or environment changed",
    )
    result = _snapshot(doc["registry"])
    _require(result.host_api_version is not None, "invalid declared registry")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--host-wheel", type=Path, required=True)
    parser.add_argument("--wheel-sha256", required=True)
    parser.add_argument("--host-revision", required=True)
    args = parser.parse_args()
    raw = generate(args.host_wheel, args.wheel_sha256, args.host_revision)
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(_sha(raw))


if __name__ == "__main__":
    main()
