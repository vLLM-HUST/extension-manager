"""Read actual assigned NPU HBM and preserve the command's original bytes."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# Historical v1 sampled observations only. Lifecycle registration requires v2.
V1_DEVICES = (0, 3)
SMI = ["/usr/local/sbin/npu-smi", "info"]
PIN = "ECPA_H4_MAPPING_SHA256"


def mapping_pin(definition):
    pin = definition.get("environment", {}).get(PIN, "")
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("missing frozen H4 NPU mapping digest")
    return pin


def validate_mapping_commands(launch):
    pins = {mapping_pin(arm) for arm in launch["arms"].values()}
    if len(pins) != 1:
        raise ValueError("H4 NPU mapping differs between arms")
    pin = pins.pop()
    for key, operation in (
        ("npu_memory_command", "memory"),
        ("device_cleanup_command", "cleanup"),
    ):
        if launch.get(key, [])[-3:] != [operation, "--mapping-sha256", pin]:
            raise ValueError("registered NPU command differs from frozen mapping")


def mapped_devices(raw, pin):
    """Freeze the exact npu-smi info -m bytes, including logical order."""
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("NPU mapping differs from frozen deployment")
    lines = [line.split() for line in raw.decode().splitlines() if line.strip()]
    if not lines or " ".join(lines[0]) != "NPU ID Chip ID Chip Logic ID Chip Name":
        raise ValueError("invalid NPU mapping header")
    logical = {}
    controllers = set()
    for row in lines[1:]:
        if len(row) == 4 and row[0].isdecimal() and row[1:] == ["1", "-", "Mcu"]:
            if int(row[0]) in controllers:
                raise ValueError("duplicate MCU mapping")
            controllers.add(int(row[0]))
            continue
        if (
            len(row) != 5
            or not row[0].isdecimal()
            or row[1] != "0"
            or row[2] not in ("0", "1")
            or row[3:] != ["Ascend", "910B2"]
            or row[2] in logical
            or int(row[0]) in logical.values()
        ):
            raise ValueError("invalid or duplicate TP2 NPU mapping")
        logical[row[2]] = int(row[0])
    if not controllers.issubset(logical.values()):
        raise ValueError("unassigned MCU mapping")
    if set(logical) != {"0", "1"}:
        raise ValueError("incomplete TP2 NPU mapping")
    return logical["0"], logical["1"]


def reclaimed(raw, devices):
    hbm_bytes(raw, devices)
    empty = re.findall(
        rb"(?m)^[ \t|]*No running processes found in NPU (\d+)[ \t|]*$", raw
    )
    if sorted(map(int, empty)) != sorted(devices):
        return False
    # Reject contradictory process rows even alongside valid empty markers.
    return not re.search(rb"(?m)^\|\s*\d+\s+\d+\s*\|\s*\d+\s*\|", raw)


def hbm_bytes(raw, devices=V1_DEVICES):
    text = raw.decode("utf-8", errors="strict")
    values = {}
    selected = None
    seen = set()
    buses = set()
    for line in text.splitlines():
        heading = re.match(r"^\|\s*(\d+)\s+910B2\s*\|", line)
        if heading:
            selected = int(heading.group(1))
            if selected in seen or selected not in devices:
                raise ValueError("unexpected or repeated physical NPU")
            seen.add(selected)
            continue
        chip = re.match(r"^\|\s*(\d+)\s*\|\s*([0-9A-Fa-f]{4}:[^ |]+)\s*\|", line)
        if not chip:
            continue
        bus = chip[2].lower()
        if chip[1] != "0" or bus in buses:
            raise ValueError("unexpected chip or duplicate NPU bus")
        buses.add(bus)
        if selected not in devices:
            raise ValueError("unassigned or duplicate NPU HBM row")
        usage = re.search(r"(?<!\S)(\d+)\s*/\s*(\d+)\s*\|\s*$", line)
        if usage is None or selected in values:
            raise ValueError("actual NPU HBM row missing or repeated")
        used, total = map(int, usage.groups())
        if not 0 <= used <= total or total <= 0:
            raise ValueError("actual NPU HBM row invalid")
        values[selected] = used * 1024 * 1024
        selected = None
    if len(devices) != 2 or len(set(devices)) != 2 or set(values) != set(devices):
        raise ValueError("actual assigned NPU HBM inventory incomplete")
    return sum(values.values())


def decode_observation(value, pin=None):
    devices = V1_DEVICES
    if pin is not None:
        mapping = value.get("mapping", {})
        if (
            value.get("schema") != "ecpa-h4-original-npu-read/v2"
            or mapping.get("argv") != SMI + ["-m"]
            or mapping.get("exit") != 0
        ):
            raise ValueError("invalid original NPU mapping command")
        devices = mapped_devices(
            base64.b64decode(mapping["stdout_base64"], validate=True), pin
        )
    elif value.get("schema") != "ecpa-h4-original-npu-read/v1":
        raise ValueError("NPU observation lacks external mapping binding")
    raw = base64.b64decode(value["stdout_base64"], validate=True)
    err = base64.b64decode(value["stderr_base64"], validate=True)
    if (
        value["argv"] != SMI
        or value["exit"] != 0
        or value["stdout_sha256"] != hashlib.sha256(raw).hexdigest()
        or value["stderr_sha256"] != hashlib.sha256(err).hexdigest()
        or value["physical_devices"] != list(devices)
        or any(type(d) is not int for d in value["physical_devices"])
    ):
        raise ValueError("original NPU read command/body changed")
    return raw, err


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=("memory", "cleanup"))
    p.add_argument("--mapping-sha256")
    a = p.parse_args()
    if os.getenv("ECPA_H4_SOURCE_OWNED_PAIR") == "1" and (
        not a.mapping_sha256 or a.mapping_sha256 != os.getenv(PIN)
    ):
        raise ValueError("source-owned command lacks its registered mapping")
    devices = V1_DEVICES
    if a.mapping_sha256 is not None:
        mapping = subprocess.run(
            SMI + ["-m"], capture_output=True, check=True, timeout=5
        )
        devices = mapped_devices(mapping.stdout, a.mapping_sha256)
    argv = SMI
    result = subprocess.run(argv, capture_output=True, check=False, timeout=20)
    value = {
        "schema": "ecpa-h4-original-npu-read/v1",
        "argv": argv,
        "exit": result.returncode,
        "physical_devices": list(devices),
        "observed_wall_ns": time.time_ns(),
        "observed_monotonic_raw_ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW),
        "stdout_base64": base64.b64encode(result.stdout).decode(),
        "stderr_base64": base64.b64encode(result.stderr).decode(),
        "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
    }
    if a.mapping_sha256 is not None:
        value.update(
            schema="ecpa-h4-original-npu-read/v2",
            mapping={
                "argv": SMI + ["-m"],
                "exit": mapping.returncode,
                "stdout_base64": base64.b64encode(mapping.stdout).decode(),
                "stderr_base64": base64.b64encode(mapping.stderr).decode(),
            },
        )
    if a.operation == "memory":
        print(json.dumps(value, sort_keys=True), file=sys.stderr)
        if result.returncode:
            return 1
        print(hbm_bytes(result.stdout, devices))
        return 0
    run = Path(os.environ["ECPA_H4_RUN_DIRECTORY"])
    if not run.is_absolute() or run.resolve() != run or not run.is_dir():
        raise ValueError("actual H4 run directory required")
    for name, raw in [
        ("terminal-npu-smi.stdout", result.stdout),
        ("terminal-npu-smi.stderr", result.stderr),
        ("terminal-npu-smi.json", json.dumps(value, sort_keys=True).encode()),
    ]:
        fd = os.open(
            run / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    empty = result.returncode == 0 and reclaimed(result.stdout, devices)
    print(json.dumps({"devices_reclaimed": empty, "original_command": value}))
    return 0 if empty else 1


if __name__ == "__main__":
    raise SystemExit(main())
