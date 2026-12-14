"""Exercise the detached wheel path with isolated synthetic byte identities."""

from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

from vllm_hust_ext import capabilities as cap
from vllm_hust_ext import capability_build as cb
from vllm_hust_ext import capability_declaration as live

INFO = "vllm-0.31+gf67ad57.dist-info"
OWNER = "vllm/owner.py"
SOURCE = b"""
from types import MappingProxyType
from vllm.owner import VERSION
EXTENSION_CAPABILITIES_SCHEMA = "vllm.extension-capabilities/v1"
HOST_EXTENSION_API_VERSION = "1.4"
_PROTOCOLS = MappingProxyType({"example.custom":VERSION,"example.literal":"1.2"})
def get_extension_capabilities():
    return {"schema_version": EXTENSION_CAPABILITIES_SCHEMA,
            "host_api_version": HOST_EXTENSION_API_VERSION, "protocols": _PROTOCOLS}
"""


def package(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name), data)
    return stream.getvalue()


@pytest.fixture
def wheel(tmp_path: Path, monkeypatch):
    for key in (cap.DECLARATION, cap.PIN):
        monkeypatch.delenv(key, raising=False)
    for name in list(sys.modules):
        if name == "vllm" or name.startswith("vllm."):
            monkeypatch.delitem(sys.modules, name)
    files = {
        "vllm/__init__.py": b"",
        "vllm/plugins/__init__.py": b"",
        "vllm/other.py": b"ORIGINAL=True",
        OWNER: b'VERSION: str = "3.9"',
        cb.REGISTRY_PATH: SOURCE,
        f"{INFO}/METADATA": b"Name: vllm\nVersion: 0.31+gf67ad57\n",
    }
    files[f"{INFO}/RECORD"] = "".join(f"{key},,\n" for key in files).encode()
    monkeypatch.setattr(
        cb, "SOURCES", {k: cb._sha(files[k]) for k in (OWNER, cb.REGISTRY_PATH)}
    )
    for key, data in files.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    monkeypatch.syspath_prepend(str(tmp_path))
    try:
        yield files
    finally:
        for name in list(sys.modules):
            if name == "vllm" or name.startswith("vllm."):
                del sys.modules[name]


def make(files):
    raw = package(files)
    digest = cb._sha(raw)
    return raw, digest, cb.build(raw, digest, cb.REVISION)


def test_bind_matches_live_bytes_and_unmodified_consumer(wheel, tmp_path, monkeypatch):
    raw, digest, artifact = make(wheel)
    pin = cb._sha(artifact)
    bound = cb.bind(raw, digest, cb.REVISION, artifact, pin)
    assert "vllm" not in sys.modules
    assert cb.build(raw, digest, cb.REVISION) == artifact
    assert json.loads(bound)["registry"]["protocols"] == {
        "example.custom": "3.9",
        "example.literal": "1.2",
    }
    output = tmp_path / "out"
    output.write_bytes(bound)
    with monkeypatch.context() as scoped:
        scoped.setenv(cap.DECLARATION, str(output))
        scoped.setenv(cap.PIN, cb._sha(bound))
        observed = cap.detect_vllm_capabilities()
        assert "vllm" not in sys.modules
    host = tmp_path / "host.whl"
    host.write_bytes(raw)
    assert live.generate(host, digest, cb.REVISION) == bound
    assert cap.detect_vllm_capabilities() == observed


@pytest.mark.parametrize(
    "fault",
    [
        "digest",
        "revision",
        "metadata",
        "missing",
        "registry",
        "owner",
        "dynamic",
        "duplicate",
        "unknown",
        "invalid-version",
        "duplicate-keys",
        "duplicated-member",
    ],
)
def test_build_rejects_wrong_source_or_unresolvable_getter(wheel, fault):
    if fault == "metadata":
        wheel[f"{INFO}/METADATA"] = b"Name: vllm\nVersion: 1.2+g0000000\n"
    if fault == "missing":
        del wheel[OWNER]
    if fault == "registry":
        wheel[cb.REGISTRY_PATH] += b"\n# changed"
    if fault == "owner":
        wheel[OWNER] = b'VERSION="1.3"'
    changes = {
        "dynamic": (b"return {", b"return dict() or {"),
        "duplicate": (b"from types", b"_PROTOCOLS = {}\nfrom types"),
        "unknown": (b"from vllm.owner", b"from vllm.shadow"),
        "invalid-version": (b'"1.2"', b'"oops"'),
        "duplicate-keys": (b"example.literal", b"example.custom"),
    }
    if fault in changes:
        src = SOURCE.replace(*changes[fault])
        wheel[cb.REGISTRY_PATH] = src
        cb.SOURCES[cb.REGISTRY_PATH] = cb._sha(src)
    raw = package(wheel)
    if fault == "duplicated-member":
        buf = io.BytesIO(raw)
        with (
            zipfile.ZipFile(buf, "a") as z,
            pytest.warns(UserWarning, match="Duplicate"),
        ):
            z.writestr(OWNER, wheel[OWNER])
        raw = buf.getvalue()
    with pytest.raises(ValueError):
        cb.build(
            raw,
            "0" * 64 if fault == "digest" else cb._sha(raw),
            "0" * 40 if fault == "revision" else cb.REVISION,
        )
    assert "vllm" not in sys.modules


@pytest.mark.parametrize(
    "fault",
    ["pin", "forged-repinned", "wheel", "installed", "inherited", "added", "preloaded"],
)
def test_bind_is_fail_closed(wheel, fault, tmp_path, monkeypatch):
    raw, digest, artifact = make(wheel)
    if fault == "forged-repinned":
        artifact = artifact.replace(b"3.9", b"2.1")
    if fault == "wheel":
        wheel["vllm/other.py"] = b"ORIGINAL=False"
        raw = package(wheel)
        digest = cb._sha(raw)
    if fault == "installed":
        (tmp_path / "vllm/other.py").write_bytes(b"ORIGINAL=False")
    if fault == "inherited":
        monkeypatch.setenv(cap.PIN, cb._sha(artifact))
    if fault == "added":
        (tmp_path / "vllm/unregistered.py").touch()
    if fault == "preloaded":
        monkeypatch.setitem(sys.modules, "vllm", None)
    with pytest.raises(ValueError):
        cb.bind(
            raw,
            digest,
            cb.REVISION,
            artifact,
            "0" * 64 if fault == "pin" else cb._sha(artifact),
        )


def test_cli_exclusive_and_required_pin(wheel, tmp_path, monkeypatch, capsys):
    raw, digest, artifact = make(wheel)
    path = tmp_path / "test.whl"
    path.write_bytes(raw)
    output = tmp_path / "out"
    common = [
        "--host-wheel",
        str(path),
        "--wheel-sha256",
        digest,
        "--host-revision",
        cb.REVISION,
    ]
    monkeypatch.setattr(sys, "argv", ["generate", "build", str(output), *common])
    cb.main()
    assert capsys.readouterr().out.strip() == cb._sha(artifact)
    with pytest.raises(FileExistsError):
        cb.main()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "generate",
            "bind",
            str(tmp_path / "bound"),
            *common,
            "--artifact",
            str(output),
        ],
    )
    with pytest.raises(SystemExit) as e:
        cb.main()
    assert e.value.code == 2 and not (tmp_path / "bound").exists()
