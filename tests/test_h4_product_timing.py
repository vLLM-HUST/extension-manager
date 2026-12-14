"""Linux CPU fixtures only. No real Host or accelerator qualification."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from experiments.formal_campaign import h4_source_owned_intake as intake
from vllm_hust_ext import cli
from vllm_hust_ext.product_timing import TRACE

BASE = Path(intake.__file__).parent


def ref(path):
    return {
        "path": path.name,
        "sha256": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def test_actual_cli_and_spawn_loader(tmp_path, monkeypatch):
    monkeypatch.setenv(TRACE, str(tmp_path))
    monkeypatch.setenv("VLLM_HUST_EXT_CONFIG", str(tmp_path / "config"))
    monkeypatch.setattr(cli, "supervise", lambda *args, **kwargs: 0)
    args = argparse.Namespace(command=["host"], dry_run=True)
    cli._run_command(args)
    assert not list(tmp_path.glob("*.jsonl"))
    begin = now()
    args.dry_run = False
    assert cli._run_command(args) == 0
    manager = next(tmp_path.glob("*.jsonl"))
    rows = [json.loads(line) for line in manager.read_text().splitlines()]
    assert tuple(row["phase"] for row in rows) == intake.MANAGER_PHASES
    (tmp_path / "h4_product_timing.pth").write_bytes(
        (BASE / "h4_product_timing.pth").read_bytes()
    )
    package = tmp_path / "vllm"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "plugins.py").write_text(
        "import os\nplugins_loaded = False\ndef load_general_plugins():\n"
        "    global plugins_loaded, _plugins_loaded_pid\n"
        "    plugins_loaded, _plugins_loaded_pid = True, os.getpid()\n"
    )
    roster = {}
    refs = {"manager": ref(manager)}
    for rank in range(2):
        result = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import site,os; site.addsitedir(os.getcwd()); "
                "from vllm.plugins import load_general_plugins as load; "
                "load(); load(); print(os.getpid())",
            ],
            cwd=tmp_path,
            env=dict(
                os.environ,
                VLLM_ECPA_LAUNCH_ID="fixture",
                PYTHONPATH=os.pathsep.join(map(str, sys.path)),
            ),
        )
        path = next(tmp_path.glob(f"{int(result)}-*.jsonl"))
        row = json.loads(path.read_bytes())
        slot = f"worker/{rank}"
        roster[slot] = {"kernel": row["kernel"]}
        refs[slot] = ref(path)
    ready = {
        "arm": "ecpa",
        "actual_manager": rows[0]["kernel"],
        "actual_host": rows[0]["kernel"],
        "native_launch": {"VLLM_ECPA_LAUNCH_ID": "fixture"},
        "actual_roster": {
            "ascend_kvcompress": roster,
            "request_lifecycle_profiler": roster,
        },
    }
    phases = intake.replay_product(tmp_path, tmp_path, ready, refs, begin, now(), now())
    assert all(phases.values())
    # An incomplete worker trace must not mask a late Manager phase.
    (tmp_path / refs["worker/1"]["path"]).unlink()
    refs["worker/1"] = None
    health = rows[-1]["end_ns"] - 1
    with pytest.raises(ValueError, match="invalid product phase"):
        intake.replay_product(tmp_path, tmp_path, ready, refs, begin, health, now())


def test_cli_failure(tmp_path, monkeypatch):
    monkeypatch.setenv(TRACE, str(tmp_path))
    config = tmp_path / "config"
    config.write_text("[]")
    monkeypatch.setenv("VLLM_HUST_EXT_CONFIG", str(config))
    with pytest.raises(ValueError):
        cli._run_command(argparse.Namespace(dry_run=False))
    row = json.loads(next(tmp_path.glob("*.jsonl")).read_bytes())
    assert row["phase"] == "discovery" and row["error"] == "ValueError"


@pytest.fixture
def pair(tmp_path):
    workers = {}
    refs = {}
    for rank, (start, end) in enumerate(((12, 22), (15, 26))):
        k = {"pid": rank + 1, "start_ticks": 8, "boot_id": "b", "session": 7}
        slot = f"worker/{rank}"
        workers[slot] = {"kernel": k}
        path = tmp_path / f"{rank + 1}-8.jsonl"
        path.write_text(
            json.dumps(
                dict(
                    kernel=k,
                    clock="CLOCK_MONOTONIC_RAW",
                    phase="worker_loading",
                    start_ns=start,
                    end_ns=end,
                    duration_ns=end - start,
                    error=None,
                    launch_id="x",
                )
            )
            + "\n"
        )
        refs[slot] = ref(path)
    ready = {
        "arm": "manual-integration",
        "actual_host": {"boot_id": "b"},
        "native_launch": {"VLLM_ECPA_LAUNCH_ID": "x"},
        "actual_roster": {
            "ascend_kvcompress": workers,
            "request_lifecycle_profiler": workers,
        },
    }
    return tmp_path, tmp_path, ready, refs, 10, 30, 40


def test_parallel_envelope_and_missing_worker(pair):
    phases = intake.replay_product(*pair)
    assert phases["worker_loading"] == {"start_ns": 12, "end_ns": 26}
    assert all(phases[k] is None for k in intake.MANAGER_PHASES)
    (pair[0] / "2-8.jsonl").unlink()
    pair[3]["worker/1"] = None
    assert intake.replay_product(*pair)["worker_loading"] is None


@pytest.mark.parametrize(
    "change",
    [
        {"clock": "CLOCK_MONOTONIC"},
        {"start_ns": 9, "duration_ns": 13},
        {"end_ns": 42, "duration_ns": 30},
        {"duration_ns": 1},
        {"error": "RuntimeError"},
        {"launch_id": "y"},
        {"kernel": {}},
        {"phase": "discovery"},
    ],
)
def test_invalid_worker_rows_even_if_rehashed(pair, change):
    path = pair[0] / "1-8.jsonl"
    path.write_text(json.dumps(json.loads(path.read_bytes()) | change) + "\n")
    pair[3]["worker/0"] = ref(path)
    with pytest.raises(ValueError):
        intake.replay_product(*pair)


def test_bad_release_or_swapped_epoch(pair):
    with pytest.raises(ValueError, match="before HTTP"):
        intake.replay_product(*pair[:-1], 29)
    pair[3]["worker/0"] = pair[3]["worker/1"]
    with pytest.raises(ValueError, match="another epoch"):
        intake.replay_product(*pair)
