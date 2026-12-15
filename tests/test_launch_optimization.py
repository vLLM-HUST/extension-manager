"""Negative paths and fresh metadata for the experimental launch fast path."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from importlib.metadata import EntryPoint, PathDistribution
from pathlib import Path
from types import SimpleNamespace

import pytest

from vllm_hust_ext import capability_declaration as declaration
from vllm_hust_ext import discovery, providers


@pytest.mark.parametrize("size", [0, 1, 262143, 262144, 262145, 700000])
def test_scan_identical_digests_on_boundaries(tmp_path, size):
    root = tmp_path / "vllm"
    target = root / "a,b" / "data"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"x" * size)
    cache = root / "__pycache__"
    cache.mkdir()
    (cache / "ignored.pyc").write_bytes(b"cache")
    actual = {}
    declaration._scan(root, "vllm", actual)
    assert actual == {"vllm/a,b/data": hashlib.sha256(target.read_bytes()).hexdigest()}
    if size:
        original = target.stat()
        target.write_bytes(b"x" * (size - 1) + b"y")
        os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
        changed = {}
        declaration._scan(root, "vllm", changed)
        assert changed != actual


@pytest.mark.parametrize("kind", ["file", "dir", "dangling", "cache", "fifo"])
def test_reject_special_members(tmp_path, kind):
    root = tmp_path / "vllm"
    root.mkdir()
    target = tmp_path / "elsewhere"
    link = root / ("__pycache__" if kind == "cache" else "link")
    if kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("POSIX fifo")
        os.mkfifo(link)
    else:
        if kind == "file":
            target.touch()
        elif kind != "dangling":
            target.mkdir()
        link.symlink_to(target, target_is_directory=target.is_dir())
    with pytest.raises(ValueError):
        declaration._scan(root, "vllm", {})


def test_scan_io_failure_closes_fd(tmp_path, monkeypatch):
    # Python os.read injection cannot intercept the native libc read.
    monkeypatch.setattr(declaration, "_NATIVE_SCAN", None)
    (tmp_path / "x").write_text("test")
    seen = []

    def fail(fd, n):
        seen.append(fd)
        raise OSError("read failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", fail)
        with pytest.raises(OSError, match="read failed"):
            declaration._scan(tmp_path, "vllm", {})
    with pytest.raises(OSError):
        os.fstat(seen[0])


def test_record_handles_quoted_names(tmp_path):
    root = tmp_path / "vllm-1.dist-info"
    root.mkdir()
    (root / "METADATA").write_text("Name: vllm\nVersion: 1\n")
    (root / "RECORD").write_text(
        '"vllm/file,part.py",,\n"vllm-1.dist-info/METADATA",,\n'
    )
    assert declaration._record_info(PathDistribution(root), tmp_path) == root


@pytest.mark.parametrize(
    "record",
    [
        "",
        '"/invalid,,\n',
        "other,,\n",
        "../vllm-1.dist-info/METADATA,,\n",
        "vllm-1.dist-info/METADATA,,\nvllm-1.dist-info/METADATA,,\n",
        "other-2.dist-info/METADATA,,\n",
    ],
)
def test_record_rejects_ambiguity_or_shadow_metadata(tmp_path, record):
    root = tmp_path / "vllm-1.dist-info"
    root.mkdir()
    (root / "METADATA").write_text("Name: vllm\nVersion: 1\n")
    (root / "RECORD").write_text(record)
    other = tmp_path / "other-2.dist-info"
    other.mkdir()
    (other / "METADATA").write_text("Name: other\nVersion: 2\n")
    with pytest.raises(ValueError):
        declaration._record_info(PathDistribution(root), tmp_path)


def test_launch_detects_added_provider_and_resets(monkeypatch):
    entries = []
    calls = []

    def enumerate_all():
        calls.append(1)
        return tuple(entries)

    monkeypatch.setattr(discovery, "entry_points", enumerate_all)
    with discovery.launch_entry_points(enabled=True):
        assert providers.provider_for("vllm").name == "vllm"
        assert providers.provider_for("vllm").name == "vllm"
    assert discovery.current_entry_points() is None and len(calls) == 1
    entries.append(
        EntryPoint(name="vllm", value="unused:func", group=providers.ENTRY_POINT_GROUP)
    )
    with (
        pytest.raises(ValueError, match="duplicate host provider"),
        discovery.launch_entry_points(enabled=True),
    ):
        providers.provider_for("vllm")
    assert discovery.current_entry_points() is None
    entries.clear()
    with discovery.launch_entry_points(enabled=True):
        assert providers.provider_for("vllm").name == "vllm"
    assert len(calls) == 3


def test_launch_rechecks_manifests_and_ownership(tmp_path, monkeypatch):
    info = tmp_path / "example-1.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: example\nVersion: 1\n")
    pkg = tmp_path / "example"
    pkg.mkdir()
    manifest = pkg / discovery.MANIFEST_FILENAMES[1]
    source = Path(__file__).parent / "fixtures/bidkv-v0.2.json"
    manifest.write_bytes(source.read_bytes())
    (info / "RECORD").write_text(f"example/{manifest.name},,\n")
    bid = "org.vllm-hust.bidkv"
    dist = PathDistribution(info)
    registration = SimpleNamespace(
        group=discovery.ENTRY_POINT_GROUP, name=bid, value="example", dist=dist
    )
    entries = [registration]
    monkeypatch.setattr(discovery, "entry_points", lambda: tuple(entries))
    with discovery.launch_entry_points(enabled=True):
        assert discovery.discover_bundles((bid,))[0].bundle_id == bid
    manifest.write_bytes(b"{}")
    with (
        pytest.raises(discovery.DiscoveryError),
        discovery.launch_entry_points(enabled=True),
    ):
        discovery.discover_bundles((bid,))
    entries.clear()
    with (
        pytest.raises(discovery.DiscoveryError, match="not installed"),
        discovery.launch_entry_points(enabled=True),
    ):
        discovery.discover_bundles((bid,))


def test_distinct_distributions_with_same_name_keep_all_entries():
    class Dist:
        calls = 0

        @property
        def metadata(self):
            self.calls += 1
            return {"Name": "shared"}

    a, b = Dist(), Dist()
    entries = [SimpleNamespace(dist=dist, group="g", name="e") for dist in [a, b, a]]
    assert discovery._index_by_distribution(entries) == {"shared": entries}
    assert (a.calls, b.calls) == (1, 1)


def test_no_opt_in_does_not_populate_snapshot(monkeypatch):
    monkeypatch.setattr(
        discovery, "entry_points", lambda: pytest.fail("unexpected scan")
    )
    with discovery.launch_entry_points(enabled=False):
        assert discovery.current_entry_points() is None


def test_vllm_launch_imports_only_selected_provider():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from vllm_hust_ext import cli
from vllm_hust_ext.providers import provider_for, providers
assert provider_for("vllm", include_external=False).name == "vllm"
for module in ("providers.mooncake", "providers.stateaxis",
               "providers.production_stack", "manager_controller", "catalog"):
    assert "vllm_hust_ext." + module not in sys.modules, module
all_providers = providers(include_external=False)
assert tuple(all_providers) == ("vllm", "mooncake", "production-stack", "stateaxis")
assert all(key == value.name for key, value in all_providers.items())
""",
        ],
        check=True,
    )


@pytest.mark.parametrize(
    "headers",
    [
        "Metadata-Version: 2.4\nName: my_pkg-v1.2\nVersion: 1\n",
        "Name: first\r\nName: second\r\n",
        "Name: folded\n more\n",
        "Name: folded\n\tmore\n",
        "Version: 1\nNAME: different-order\n",
        "Name: =?utf-8?q?package?=\n",
        "Name: no-newline",
        "Name: with-space \n",
    ],
)
def test_distribution_index_keeps_metadata_name_semantics(tmp_path, headers):
    dist = PathDistribution(tmp_path)
    (tmp_path / "METADATA").write_bytes(headers.encode())
    assert discovery._distribution_name(dist) == dist.metadata["Name"]


def test_index_preserves_collisions_and_refreshes(tmp_path):
    entries = []
    for dirname in ("x", "y"):
        root = tmp_path / dirname
        root.mkdir()
        (root / "METADATA").write_bytes(b"Metadata-Version: 2.3\nName: same\n")
        entries.append(SimpleNamespace(dist=PathDistribution(root), group="g"))
    assert discovery._index_by_distribution(entries) == {"same": entries}
    (tmp_path / "x/METADATA").write_bytes(b"Name: edited\n")
    assert discovery._index_by_distribution(entries) == {
        "edited": entries[:1],
        "same": entries[1:],
    }


def test_pinned_scanner_refuses_bad_binding(tmp_path, monkeypatch):
    target = tmp_path / "scanner.so"
    target.write_bytes(b"wrong binary")
    monkeypatch.setattr(declaration, "_NATIVE_SCAN", (str(target), "0" * 64))
    with pytest.raises(ValueError, match="scanner binding"):
        declaration._scan(tmp_path, "vllm", {})


@pytest.mark.skipif(sys.platform != "linux", reason="Linux native experiment")
def test_native_payload_and_errors(tmp_path, monkeypatch):
    import shutil

    if not shutil.which("gcc"):
        pytest.skip("native experiment requires gcc")
    root = tmp_path / "tree"
    root.mkdir()
    for i, length in enumerate((0, 1, 262143, 262144, 262145, 1000000)):
        (root / str(i)).write_bytes(b"x" * length)
    lib = tmp_path / "scan.so"
    src = Path(__file__).parents[1] / "tools/h4_native_scan/scan.c"
    proc = subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-Wall",
            "-Werror",
            "-shared",
            "-fPIC",
            "-pthread",
            str(src),
            "-o",
            str(lib),
            "-l:libcrypto.so.3",
        ],
        capture_output=True,
        text=True,
    )
    if "cannot find -l:libcrypto.so.3" in proc.stderr:
        pytest.skip("native experiment requires OpenSSL 3")
    assert proc.returncode == 0, proc.stderr
    expected = {}
    monkeypatch.setattr(declaration, "_NATIVE_SCAN", None)
    declaration._scan(root, "vllm", expected)
    binding = (str(lib), hashlib.sha256(lib.read_bytes()).hexdigest())
    monkeypatch.setattr(declaration, "_NATIVE_SCAN", binding)
    got = {}
    declaration._scan(root, "vllm", got)
    assert got == expected
    file = root / "1"
    before = file.stat()
    file.write_bytes(b"y")
    os.utime(file, ns=(before.st_atime_ns, before.st_mtime_ns))
    declaration._scan(root, "vllm", got)
    assert got != expected
    link = root / "link"
    link.symlink_to(file)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in (root, link, fifo, tmp_path / "missing"):
        output = {}
        descriptors = set(os.listdir("/proc/self/fd"))
        with pytest.raises(OSError):
            declaration._native_scan(
                binding, [("ok", str(file)), ("invalid", str(path))], output
            )
        assert output == {}
        assert set(os.listdir("/proc/self/fd")) == descriptors
    with pytest.raises(ValueError, match="linked"):
        declaration._scan(root, "vllm", {})


@pytest.mark.parametrize("kind", ["module.py", "module/__init__.py", "module.abi3.so"])
def test_target_must_still_exist_in_registration(tmp_path, kind):
    info = tmp_path / "plugin.dist-info"
    info.mkdir()
    dist = PathDistribution(info)
    target = tmp_path / kind
    target.parent.mkdir(exist_ok=True)
    target.touch()
    (info / "RECORD").write_text(f"{kind},,\n")
    item = SimpleNamespace(dist=dist, value="module:callback")
    current = dist.files
    assert discovery._entry_point_target_is_packaged(item, current)
    target.unlink()
    assert not discovery._entry_point_target_is_packaged(item, current)


def test_reject_record_change_during_discovery(tmp_path, monkeypatch):
    info = tmp_path / "plugin.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: plugin\nVersion: 1\n")
    root = tmp_path / "plugin"
    root.mkdir()
    name = discovery.MANIFEST_FILENAMES[0]
    (root / name).touch()
    record = info / "RECORD"
    record.write_text(f"plugin/{name},,\n")
    item = SimpleNamespace(
        name="p",
        dist=PathDistribution(info),
        group=discovery.ENTRY_POINT_GROUP,
        value="plugin",
    )
    monkeypatch.setattr(discovery, "entry_points", lambda: [item])

    def change(_):
        record.write_text("")
        return SimpleNamespace(
            bundle_id="p", activation=SimpleNamespace(entry_points=())
        )

    monkeypatch.setattr(discovery, "load_manifest", change)
    with (
        discovery.launch_entry_points(enabled=True),
        pytest.raises(discovery.DiscoveryError, match="RECORD changed"),
    ):
        discovery.discover_bundles(("p",))
