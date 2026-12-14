"""A tiny installed wheel with a live, immutable Host protocol mapping."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

from vllm_hust_ext import capabilities as cap
from vllm_hust_ext import capability_declaration as decl
from vllm_hust_ext import cli
from vllm_hust_ext.config import UserConfig
from vllm_hust_ext.manifest import parse_manifest
from vllm_hust_ext.providers.vllm import VllmProvider

REVISION = "abcdef0" + "1" * 33
INFO = "vllm-0.28.2+gabcdef0.dist-info"
POLICY = "vllm.preemption-policy"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for key in (cap.DECLARATION, cap.PIN):
        monkeypatch.delenv(key, raising=False)
    for key in list(sys.modules):
        if key == "vllm" or key.startswith("vllm."):
            monkeypatch.delitem(sys.modules, key)
    files = {
        "vllm/__init__.py": "",
        "vllm/events.py": "VERSION = '1.7'\n",
        "vllm/plugins/__init__.py": "",
        "vllm/plugins/extension_capabilities.py": (
            "from types import MappingProxyType\n"
            "from vllm.events import VERSION\n"
            "def get_extension_capabilities():\n"
            "    return {'schema_version':'vllm.extension-capabilities/v1',"
            "'host_api_version':'1.4',"
            "'protocols':MappingProxyType({'vllm.preemption-policy':VERSION})}\n"
        ),
        f"{INFO}/METADATA": "Name: vllm\nVersion: 0.28.2+gabcdef0\n",
    }
    files[f"{INFO}/RECORD"] = "".join(f"{key},,\n" for key in files)
    wheel = tmp_path / "host.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for key, value in files.items():
            path = tmp_path / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value.encode())
            archive.writestr(key, value)
    # A second, lower-priority distribution must not displace the actual Host.
    secondary = tmp_path / "system" / "vllm-0.23.dist-info"
    secondary.mkdir(parents=True)
    (secondary / "METADATA").write_text("Name: vllm\nVersion: 0.23\n")
    monkeypatch.syspath_prepend(str(secondary.parent))
    monkeypatch.syspath_prepend(str(tmp_path))
    try:
        yield wheel
    finally:
        clear_imports()


def clear_imports():
    for key in list(sys.modules):
        if key == "vllm" or key.startswith("vllm."):
            del sys.modules[key]


@pytest.fixture
def pinned(host: Path, monkeypatch: pytest.MonkeyPatch):
    path = host.parent / "declaration.json"
    path.write_bytes(decl.generate(host, sha(host), REVISION))
    reference = cap.detect_vllm_capabilities()
    assert reference.protocol_versions == {POLICY: "1.7"}
    clear_imports()
    monkeypatch.setenv(cap.DECLARATION, str(path))
    monkeypatch.setenv(cap.PIN, sha(path))
    assert cap.detect_vllm_capabilities() == reference
    assert "vllm" not in sys.modules
    return path


@pytest.mark.parametrize("failure", ["wheel", "revision", "member", "extra", "shadow"])
def test_preparation_rejects_wrong_authority(host, failure, monkeypatch):
    if failure == "member":
        (host.parent / "vllm/events.py").write_bytes(b"VERSION='2.0'")
    if failure == "extra":
        (host.parent / "vllm/shadow.py").touch()
    if failure == "shadow":
        other = host.parent / "first" / "vllm"
        other.mkdir(parents=True)
        (other / "__init__.py").touch()
        monkeypatch.syspath_prepend(str(other.parent))
    with pytest.raises(ValueError):
        decl.generate(
            host,
            "0" * 64 if failure == "wheel" else sha(host),
            "0" * 40 if failure == "revision" else REVISION,
        )
    assert "vllm" not in sys.modules


@pytest.mark.parametrize(
    "failure",
    [
        "missing-pin",
        "missing-path",
        "missing-file",
        "tamper",
        "pin",
        "source",
        "extra",
        "metadata",
        "search-path",
        "env",
        "schema",
        "malformed",
        "duplicate",
        "symlink",
    ],
)
def test_refuse_without_fallback(pinned, failure, monkeypatch):
    root = pinned.parent
    if failure == "missing-pin":
        monkeypatch.delenv(cap.PIN)
    elif failure == "missing-path":
        monkeypatch.delenv(cap.DECLARATION)
    elif failure == "missing-file":
        pinned.rename(root / "hidden")
    elif failure == "tamper":
        pinned.write_bytes(pinned.read_bytes().replace(b"1.7", b"1.9"))
    elif failure == "pin":
        monkeypatch.setenv(cap.PIN, "0" * 64)
    elif failure == "source":
        (root / "vllm/events.py").write_bytes(b"VERSION='3.0'")
    elif failure == "extra":
        (root / "vllm/other.py").touch()
    elif failure == "metadata":
        (root / INFO / "INSTALLER").write_text("new")
    elif failure == "search-path":
        monkeypatch.setenv("PYTHONPATH", str(root))
    elif failure == "env":
        monkeypatch.setenv("VLLM_TARGET_DEVICE", "changed")
    elif failure == "symlink":
        link = root / "link"
        link.symlink_to(pinned)
        monkeypatch.setenv(cap.DECLARATION, str(link))
    else:
        doc = json.loads(pinned.read_bytes())
        if failure == "schema":
            doc["registry"]["schema_version"] = "unsupported"
        elif failure == "malformed":
            doc["registry"]["protocols"][POLICY] = "bad"
        raw = decl._encode(doc) + b"\n"
        if failure == "duplicate":
            raw = b'{"schema":"ignored",' + raw[1:]
        pinned.write_bytes(raw)
        monkeypatch.setenv(cap.PIN, sha(pinned))
    with pytest.raises(ValueError):
        cap.detect_vllm_capabilities()
    assert "vllm" not in sys.modules


def test_validate_once_per_run_and_keep_provider_checks(pinned, monkeypatch):
    manifest = parse_manifest(
        json.loads((Path(__file__).parent / "fixtures/bidkv-v0.2.json").read_text())
    )
    calls = []
    original = decl._installation

    def counted():
        calls.append(1)
        return original()

    monkeypatch.setattr(decl, "_installation", counted)
    with cap.launch_capabilities():
        cap.detect_vllm_capabilities().protocol_versions.clear()
        assert VllmProvider().check(manifest, {}).compatible is None
        profile = dict(manifest.activation.additional_config)[
            "_manager_runtime_qualification"
        ]
        qualified = {"runtime_qualification": {"status": "passed", **profile}}
        assert VllmProvider().check(manifest, qualified).compatible is True
        assert cap.detect_vllm_capabilities().protocol_versions == {POLICY: "1.7"}
    assert len(calls) == 1
    doc = json.loads(pinned.read_bytes())
    doc["registry"]["protocols"][POLICY] = "2.0"
    pinned.write_bytes(decl._encode(doc) + b"\n")
    monkeypatch.setenv(cap.PIN, sha(pinned))
    with cap.launch_capabilities():
        assert VllmProvider().check(manifest, qualified).compatible is False
    assert len(calls) == 2
    assert "vllm" not in sys.modules


def test_generation_calls_live_getter_and_rejects_invalid(host, monkeypatch):
    def invalid(name):
        from types import SimpleNamespace

        assert name == decl.REGISTRY
        return SimpleNamespace(
            __file__=str(host.parent / "vllm/plugins/extension_capabilities.py"),
            get_extension_capabilities=lambda: {"protocols": {}},
        )

    monkeypatch.setattr(decl, "import_module", invalid)
    with pytest.raises(ValueError, match="invalid live registry"):
        decl.generate(host, sha(host), REVISION)


def test_reproducible_generation_and_exclusive_output(host, monkeypatch, capsys):
    path = host.parent / "output.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "generate",
            str(path),
            "--host-wheel",
            str(host),
            "--wheel-sha256",
            sha(host),
            "--host-revision",
            REVISION,
        ],
    )
    decl.main()
    assert capsys.readouterr().out.strip() == sha(path)
    clear_imports()
    assert decl.generate(host, sha(host), REVISION) == path.read_bytes()
    clear_imports()
    with pytest.raises(FileExistsError):
        decl.main()


def test_scope_resets_even_after_exception(pinned):
    with pytest.raises(RuntimeError), cap.launch_capabilities():
        raise RuntimeError()
    pinned.write_bytes(b"{}")
    with pytest.raises(ValueError, match="digest"):
        cap.detect_vllm_capabilities()


def test_cli_strips_experiment_inputs_and_rechecks(pinned, monkeypatch):
    seen = []

    def supervise(command, *, env, **kwargs):
        seen.append(env)
        return 0

    monkeypatch.setattr(cli, "load_config", UserConfig)
    monkeypatch.setattr(cli, "supervise", supervise)
    args = argparse.Namespace(dry_run=False, command=["host"])
    assert cli._run_command(args) == 0
    assert cap.PIN not in seen[0] and cap.DECLARATION not in seen[0]
    assert os.environ[cap.DECLARATION] == str(pinned)
    pinned.write_bytes(b"{}")
    with pytest.raises(ValueError, match="digest"):
        cli._run_command(args)
    assert len(seen) == 1
