# R4p deployment build and independent verification

R4p retains the default pinned Host declaration in #274. Ordinary Python
builds use the serial scanner. The optional Linux build below pins one
installation-specific library. It requires CPython, pthreads, a C11 compiler
and the OpenSSL 3 EVP ABI. A wheel containing that absolute binding is
private and location-specific despite its Python wheel tag. Never distribute
it as the generic wheel.

## What changed

* The launch CLI defers catalog, formal-controller, unrelated provider and
  default config-directory imports. The built-in provider registry still
  enumerates every provider and checks external collisions.
* One launch uses the standard entry point snapshot. For ordinary wheel
  metadata a simple leading ASCII Name header avoids a full mail parser.
  Custom distributions and nonstandard headers keep the standard parser.
  Identity still comes from metadata. Same-name collisions remain visible.
* Discovery can reuse the selected distribution's file inventory within
  one registration. It rereads RECORD, checks target existence and avoids
  repeated path construction. There is no persistent discovery cache.
* The compiler-pinned scanner hashes every selected file to EOF on up to
  eight threads. Traversal still rejects links and special members and
  excludes bytecode directories from the Host declaration. Open uses
  O_NOFOLLOW and the descriptor must identify a regular file. Any failed
  scan aborts verification before results enter the payload. The serial
  path remains available in builds without a binding. A broken binding
  never selects it automatically.
* The private Manager site uses checked-hash bytecode. Its full contents
  need independent verification in addition to Python's header checks.

## Source correspondence

The nonformal ARM build was derived from
`8cf18bfddf40de4c92a79a88654c558fdba4987a` and the R4 implementation.
The archived offline commit is
`f85c9d2384cb02ae8cd5609b2d839e1e42a34a29`.
The unbound product sources in this delivery match that build after
reversing one generated assignment in `capability_declaration.py`.
The original compiler input and binding generator are preserved.
The new independent verifier, tests and documentation run outside startup.
They do not retroactively certify the archived installation.

## Build

Use a trusted, fixed toolchain and interpreter. Prepare a clean reviewed
checkout, a separate disposable copy with identical contents and a private
absolute build directory. In the example, REVIEW is the unmodified checkout,
STAGE the copy, BUILD the private directory, CC the canonical compiler path,
PY the trusted Python executable, and WHEELHOUSE the verified offline
dependency directory. Run from a clean shell and record the compiler, linker,
headers, loader environment, Python, dependencies, command lines and digests.

```sh
set -eu
umask 077
LIB="$BUILD/scan.so"
SITE="$BUILD/site"
"$CC" -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared -pthread \
  -Wl,-z,defs,-z,relro,-z,now -o "$LIB" \
  "$REVIEW/tools/h4_native_scan/scan.c" -l:libcrypto.so.3
sha256sum "$LIB"
```

Obtain LIB_SHA from an independent rebuild of the same reviewed source.
Do not use a sidecar supplied by the candidate as authority. Compare the
two trees before pinning. The pinning command modifies only the disposable
copy and prints the generated module digest. Check that the only source
difference is the single tuple containing the canonical path and digest.

```sh
"$PY" -I -S -B "$STAGE/tools/h4_native_scan/pin.py" "$LIB" "$LIB_SHA"
"$PY" -m pip wheel --no-index --find-links "$WHEELHOUSE" --no-deps \
  -w "$BUILD/wheels" "$STAGE"
set -- "$BUILD"/wheels/*.whl
test "$#" = 1
WHEEL=$1
"$PY" -m pip install --no-index --no-deps --no-compile --target "$SITE" "$WHEEL"
```

Install the separately verified early dependencies into this same clean
site before compilation. The original private site included packaging and
platformdirs. Keep site contents identical across arms. Compile once at the
final absolute paths and disable bytecode writes throughout launch.

```sh
"$PY" -I -S -B -m compileall -q -f --invalidation-mode checked-hash "$SITE"
export PYTHONDONTWRITEBYTECODE=1
```

The historical build used `py_compile` with checked hashes, optimization
level zero, real filenames and a fixed hash seed. The independent preflight
rebuilds in a fresh isolated compiler process and compares **every byte**.
Reject any mismatch, including compiler-version or path differences.

## Fail-closed external preflight

Use a trusted control plane before any candidate import. Independently
resolve and review every loader and dependency path in the target environment,
including preloads and transitive dependencies. Use canonical paths. The
two libraries below are the minimum. Append one `--dependency` for every
other mapped dependency. The verifier validates the list you supply. It
cannot discover omitted mappings or authenticate the compiler itself.

```sh
VERIFY="$REVIEW/tools/h4_native_scan/verify.py"
set -- --compiler "$CC" --library "$LIB" --site "$SITE" --wheel "$WHEEL" \
  --dependency "$LIBCRYPTO" --dependency "$LIBC"
# Extend "$@" with the complete independently reviewed dependency list.
"$PY" -I -S -B "$VERIFY" "$@" --propose "$BUILD/proposal.json"
```

The proposal contains private paths and environment values. Keep it private.
A separate reviewer must check the source revision, toolchain, wheel
provenance, full private site, enabled dependencies, loader resolution and
other Python search roots. Record the resulting inventory and digest in an
independently controlled deployment manifest. Never automatically pass a
proposal digest back as an approval.

```sh
"$PY" -I -S -B "$VERIFY" "$@" --approved "$APPROVED" --sha256 "$APPROVED_SHA"
```

The verifier recompiles the scanner from the reviewed checkout, checks wheel
RECORD, compares the wheel and installed modules to the only allowed source
transformation, and independently rebuilds all private-site bytecode without
loading it. It rejects extras, omissions, links and changed inventories.
Use immutable trusted paths, including parent directories, the interpreter,
the dynamic loader, other caches and all dependencies. Recheck at the launch
boundary and after the run. Hash checks alone cannot exclude concurrent file
replacement. The verifier does not authorize deployment, replace existing
source gates or change timing boundaries. Keep build and preflight costs
separate from observed per-start costs.

The [Host declaration procedure](../../experiments/formal_campaign/H4_CAPABILITY_DECLARATION.md)
still applies. Rebind and verify the live getter, refresh all source, wheel,
config and registration pins, and repeat qualification after any change.
A trusted platform-specific build requires review of the generated source
and the external native closure before admission. For a rollback, build
from the unbound reviewed checkout and repeat the same deployment checks.

## Regression checks

```sh
python -m pytest -q tests/test_launch_optimization.py tests/test_r4p_preflight.py \
  tests/test_discovery.py tests/test_capability_declaration.py tests/test_providers.py
python -m ruff check .
python -m mypy
```

Linux integration tests require GCC and libcrypto.so.3. A skip on a host
without these prerequisites does not qualify a native build.

### CPython 3.10 only

For the compileall step above, CPython 3.10 serializes frozen sets in hash-dependent
order. In a clean trusted directory, use the following command with absolute paths.
The verifier fixes the same seed, removes the current directory from the child
import path and compares the entire cache file. Keep the verifier itself isolated
with -I -S -B. The measured CPython 3.12 build is unchanged.

```sh
env -i PYTHONHASHSEED=0 "$PY" -S -B -m compileall -q -f --invalidation-mode checked-hash "$SITE"
```
