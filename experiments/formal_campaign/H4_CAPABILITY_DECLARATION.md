# Opt-in Host capability declarations

This experiment lets Manager check a previously verified Host registry without
importing vLLM in the Manager process. Leave both environment variables unset
to use the existing dynamic probe. The Host still starts in its own process.
The startup deadline, compatibility checks and campaign protocol are unchanged.

## Build and bind

The static extractor supports only Host revision
`f67ad57c854940a90ddfa82a4a984bb6ce2ff923`. Review the four source digests
and getter semantics before supporting a different revision. Do not use static
extraction for a registry whose values depend on runtime state.

Use an independently verified wheel and lowercase SHA-256 hex pins. Run bind
in the exact Python installation and environment used for launch. Use fresh
output paths. Each command prints the digest of its output. Record each pin
in the trusted deployment manifest and verify it independently before use.

```sh
unset ECPA_EXPERIMENT_CAPABILITY_FILE ECPA_EXPERIMENT_CAPABILITY_SHA256
REV=f67ad57c854940a90ddfa82a4a984bb6ce2ff923
python -m vllm_hust_ext.capability_build build registry.json \
  --host-wheel "$WHEEL" --wheel-sha256 "$WHEEL_SHA" --host-revision "$REV"
python -m vllm_hust_ext.capability_build bind bound.json \
  --host-wheel "$WHEEL" --wheel-sha256 "$WHEEL_SHA" --host-revision "$REV" \
  --artifact registry.json --artifact-sha256 "$REGISTRY_SHA"
ECPA_EXPERIMENT_CAPABILITY_FILE="$(realpath bound.json)" \
ECPA_EXPERIMENT_CAPABILITY_SHA256="$BOUND_SHA" \
  vllm-hust-ext run -- python -m vllm.entrypoints.cli.main serve "$MODEL"
```

Manager checks the bound declaration and installed files on each launch.
Only the current launch shares entry point enumeration and the validated
snapshot. Both experiment variables are removed before starting the Host.
An invalid declaration stops the launch. To revert, unset both variables.

## Trust and verification

Keep the interpreter, dependencies and installation immutable. The digest
cannot establish authenticity if an actor can replace both the file and its
pin. Preserve the independent source and wheel checks. The installation scan
does not validate bytecode caches, external scripts, import hooks or every
dependency. Recheck the live getter and regenerate bindings after installation,
dependency, environment or search path changes.

Run the focused checks from a checkout with the project test dependencies.

```sh
PYTHONPATH="$PWD/src:$PWD" python -m pytest -q \
  tests/test_capability_build.py tests/test_capability_declaration.py \
  tests/test_launch_optimization.py tests/test_cli.py
```

Before deployment compare the declared snapshot with the real getter on the
same installation. Verify both enabled and default launches, including missing
and changed inputs. Account for build and bind separately from Manager phases,
worker loading and time to HTTP readiness. This experiment grants no campaign
admission.
