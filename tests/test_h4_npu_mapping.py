"""No accelerator commands. Replay synthetic copies of the SMI table layout."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from experiments.formal_campaign import h4_npu_observation as npu
from experiments.formal_campaign import h4_owned_resources as owned
from experiments.formal_campaign.h4_source_owned_intake import verify_device_cleanup

MAPPING = b"""NPU ID    Chip ID    Chip Logic ID    Chip Name
1 0 0 Ascend 910B2
1 1 - Mcu
2 0 1 Ascend 910B2
2 1 - Mcu
"""
INFO = b"""| 1     910B2 | OK |
| 0 | 0000:01:00.0 | 0  0 / 0  3462 / 65536 |
| 2     910B2 | OK |
| 0 | 0000:C2:00.0 | 0  0 / 0  3459 / 65536 |
| No running processes found in NPU 1    |
| No running processes found in NPU 2    |
"""
PIN = hashlib.sha256(MAPPING).hexdigest()
MEM = ["helper", "memory", "--mapping-sha256", PIN]
CLEAN = ["helper", "cleanup", "--mapping-sha256", PIN]


def test_frozen_arm_and_commands():
    launch = dict(
        arms={arm: {"environment": {npu.PIN: PIN}} for arm in ("a", "b", "c")},
        npu_memory_command=MEM,
        device_cleanup_command=CLEAN,
    )
    npu.validate_mapping_commands(launch)
    for key in ("npu_memory_command", "device_cleanup_command"):
        with pytest.raises(ValueError):
            npu.validate_mapping_commands(launch | {key: launch[key][:-1] + ["a" * 64]})
    launch["arms"]["a"]["environment"][npu.PIN] = "0" * 64
    with pytest.raises(ValueError):
        npu.validate_mapping_commands(launch)


@pytest.mark.parametrize(
    "mapping",
    [
        MAPPING.replace(b"2 0 1 Ascend 910B2\n", b""),
        MAPPING.replace(b"2 0 1", b"1 0 1"),
        MAPPING.replace(b"2 0 1", b"2 0 0"),
        MAPPING + b"3 0 2 Ascend 910B2\n",
        MAPPING.replace(b"910B2", b"910B3"),
        MAPPING + b"1 1 - Mcu\n",
        MAPPING + b"9 1 - Mcu\n",
    ],
)
def test_bad_mapping_even_if_frozen(mapping):
    with pytest.raises(ValueError):
        npu.mapped_devices(mapping, hashlib.sha256(mapping).hexdigest())


def test_mapping_is_ordered_and_not_a_replacement_constant():
    other = MAPPING.replace(b"1 0 0", b"7 0 0").replace(b"1 1 -", b"7 1 -")
    assert npu.mapped_devices(other, hashlib.sha256(other).hexdigest()) == (7, 2)
    with pytest.raises(ValueError):
        npu.mapped_devices(other, PIN)


@pytest.mark.parametrize(
    "raw",
    [
        INFO.split(b"| 2 ")[0],
        INFO + INFO,
        INFO.replace(b"C2:", b"01:"),
        INFO.replace(b"3459", b"-3459"),
        INFO.replace(b"| 0 |", b"| 1 |"),
        INFO.replace(b"| 2 ", b"| 3 "),
        INFO + INFO.splitlines(keepends=True)[1],
    ],
)
def test_missing_duplicate_or_other_card(raw):
    with pytest.raises(ValueError):
        npu.hbm_bytes(raw, (1, 2))


def test_cleanup_rejects_prefix_duplicates_and_busy_rows():
    assert npu.reclaimed(INFO, (1, 2))
    assert not npu.reclaimed(INFO.replace(b"NPU 1", b"NPU 10"), (1, 2))
    assert not npu.reclaimed(
        INFO + b"| No running processes found in NPU 2 |\n", (1, 2)
    )
    assert not npu.reclaimed(INFO + b"| 1 0 | 123 | python |\n", (1, 2))


def test_collect_archive_cleanup_and_forgery(tmp_path, monkeypatch, capsys):
    run = tmp_path / "start"
    run.mkdir()
    monkeypatch.setenv("ECPA_H4_RUN_DIRECTORY", str(run))

    def fake(argv, **kwargs):
        assert argv in (npu.SMI, npu.SMI + ["-m"])
        return SimpleNamespace(
            returncode=0, stdout=MAPPING if argv[-1] == "-m" else INFO, stderr=b""
        )

    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(sys, "argv", MEM)
    monkeypatch.delenv("ECPA_H4_SOURCE_OWNED_PAIR", raising=False)
    assert npu.main() == 0
    output = capsys.readouterr()
    assert int(output.out) == 6921 * 1024 * 1024
    mem = json.loads(output.err)
    assert mem["physical_devices"] == [1, 2]
    assert npu.decode_observation(mem, PIN) == (INFO, b"")
    with pytest.raises(ValueError):
        npu.decode_observation(mem | {"physical_devices": [2, 1]}, PIN)
    with pytest.raises(ValueError):
        npu.decode_observation(mem)
    monkeypatch.setenv("ECPA_H4_SOURCE_OWNED_PAIR", "1")
    monkeypatch.setattr(sys, "argv", CLEAN[:2])
    with pytest.raises(ValueError, match="registered mapping"):
        npu.main()
    monkeypatch.setenv(npu.PIN, PIN)
    monkeypatch.setattr(sys, "argv", CLEAN)
    assert npu.main() == 0
    stdout = capsys.readouterr().out

    def bind(name, text):
        path = run / name
        path.write_text(text)
        return {
            "path": str(path.relative_to(tmp_path)),
            "sha256": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    report = {
        "device_observation": {
            "command": CLEAN,
            "returncode": 0,
            "stdout": bind("device-cleanup.stdout", stdout),
        }
    }
    record = {
        "start_id": "start",
        "cleanup": {"devices_reclaimed": True},
        "artifacts": {"cleanup_report": bind("cleanup.json", json.dumps(report))},
    }
    verify_device_cleanup(tmp_path, record, PIN)
    (run / "terminal-npu-smi.stdout").write_bytes(b"tampered")
    with pytest.raises(ValueError):
        verify_device_cleanup(tmp_path, record, PIN)

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0,
            stdout=output.out,
            stderr=json.dumps(
                dict(
                    mem,
                    observed_monotonic_raw_ns=time.clock_gettime_ns(
                        time.CLOCK_MONOTONIC_RAW
                    ),
                )
            ),
        ),
    )
    sampler = owned.OwnedTreeResourceSampler(
        os.getpid(), MEM, archive=run / "samples.json"
    )
    sampler.start()
    metrics = sampler.finish()
    assert metrics["peak_device_memory_bytes"] == 6921 * 1024 * 1024
    data = owned.verify_archive(sampler.archive, sampler.root, metrics, PIN)
    with pytest.raises(ValueError):
        owned.verify_archive(sampler.archive, sampler.root, metrics, "a" * 64)
    assert data["observed_cadence"]["sample_count"] >= 2
    for field in ("observed_cadence", "clock_ticks_per_second"):
        saved = data[field]
        data[field] = None
        sampler.archive.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            owned.verify_archive(sampler.archive, sampler.root, metrics, PIN)
        data[field] = saved
    obs = data["samples"][0]["device_observation"]
    saved = obs["end_ns"]
    obs["end_ns"] = 0
    sampler.archive.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="sample window"):
        owned.verify_archive(sampler.archive, sampler.root, metrics, PIN)
    obs["end_ns"] = saved
    mem["mapping"]["stdout_base64"] = base64.b64encode(
        MAPPING.replace(b"2 0 1", b"3 0 1")
    ).decode()
    data["samples"][0]["device_observation"]["stderr"] = json.dumps(mem)
    sampler.archive.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="frozen"):
        owned.verify_archive(sampler.archive, sampler.root, metrics, PIN)
