"""Negative paths and fresh metadata for the experimental launch fast path."""

from __future__ import annotations

import hashlib
import os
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
