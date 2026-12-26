#!/usr/bin/env bash
set -euo pipefail
umask 077
# Held public-only recipe. Do not publish/execute until exact owner approval.
test "${RUNNER_OS:-}" = Linux && test "${RUNNER_ARCH:-}" = X64
test "$(uname -m)" = x86_64
test "${GITHUB_REPOSITORY:-}" = 'GreenHaze78/windows-runtime-probe'
ROOT="$(mktemp -d "${RUNNER_TEMP:?}/public-linux-core-XXXXXXXX")"
trap 'rm -rf -- "$ROOT"' EXIT
RECIPE="$(pwd -P)"
PY="${RUNNER_TOOL_CACHE:?}/Python/3.14.11/x64/bin/python"
if ! test -x "$PY"; then
  test -n "${VERIFIED_PORTABLE_ROOT:-}"
  PY="$VERIFIED_PORTABLE_ROOT/python/bin/python3.14"
fi
test -x "$PY"
/usr/bin/python3 -I -S -B "$RECIPE/public_kernel_offline_exec.py" "$PY" -I -S -B -c 'import sys; assert sys.version_info[:3]==(3,14,11);print(sys.version.split()[0])'
# Explicit pre-provisioned official runner toolchain; never rustup install.
RUST="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
CARGO="$RUST/cargo"; RUSTC="$RUST/rustc"
test -x "$CARGO" && test -x "$RUSTC"
"$RUSTC" --version --verbose
"$CARGO" --version
test "$("$RUSTC" --version | cut -d' ' -f2)" = 1.100.1
test "$("$RUSTC" --version --verbose | sed -n 's/^host: //p')" = x86_64-unknown-linux-gnu
sha256sum "$PY" "$RUSTC" "$CARGO" /usr/bin/gcc /usr/bin/ld
test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -gt 6291456
test "$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')" -gt 6291456
/usr/bin/python3 -I -S -B "$RECIPE/public_linux_source_fetch.py" "$ROOT/archives" "$ROOT/typing"
/usr/bin/python3 -I -S -B "$RECIPE/stage_crates.py" "$ROOT/archives" "$ROOT/vendored"
/usr/bin/python3 -I -S -B -c 'import sys;sys.path.insert(0,sys.argv[1]);from stage_public_nlp import project_wheel;assert callable(project_wheel)' "$RECIPE"
mkdir "$ROOT/cargo-home" "$ROOT/home"
cat > "$ROOT/cargo-home/config.toml" <<EOF
[source.crates-io]
replace-with = "exact-vendored-sources"
[source.exact-vendored-sources]
directory = "$ROOT/vendored/vendor"
[net]
offline = true
EOF
# Build-only environment, no repository credentials or user variables.
run() {
 env -i PATH="$RUST:/usr/bin:/bin" HOME="$ROOT/home" LANG=C.UTF-8 CARGO_HOME="$ROOT/cargo-home" CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$ROOT/target" RUSTC="$RUSTC" PYO3_PYTHON="$PY" PYO3_BUILD_EXTENSION_MODULE=1 CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_LTO=fat RUSTFLAGS="-C force-frame-pointers=yes -C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack -C link-arg=-Wl,--build-id=sha1 --remap-path-prefix=$ROOT=/public-source-build" /usr/bin/python3 -I -S -B "$RECIPE/public_kernel_offline_exec.py" "$@"
}
cd "$ROOT/vendored/source"
run --public-rust-build-ipc "$CARGO" tree --locked --offline --target x86_64-unknown-linux-gnu --edges normal,build --prefix none > "$ROOT/tree.log"
if grep -Ei '^(wit-bindgen-rt|wasi|wasip2|wasm-bindgen)([[:space:]]|$)' "$ROOT/tree.log";then exit 1;fi
echo PUBLIC_NATIVE_TREE_EXCLUDES_WASM
for pass in 1;do
 test ! -e "$ROOT/target"
 run --public-rust-build-ipc "$CARGO" build --release --lib --target x86_64-unknown-linux-gnu --locked --offline --jobs 2
 BINARY="$ROOT/target/x86_64-unknown-linux-gnu/release/lib_pydantic_core.so"
 test -f "$BINARY"
 cp "$BINARY" "$ROOT/core-$pass.so"
 echo "PUBLIC_FRESH_LINUX_CORE_REBUILD $pass $(sha256sum "$ROOT/core-$pass.so" | cut -d' ' -f1) $(stat -c %s "$ROOT/core-$pass.so")"
 rm -rf "$ROOT/target"
done
test "$(sha256sum "$ROOT/core-1.so" | cut -d' ' -f1)" = 791e0ff21c94059bc992d7aaa80bcf28d253b3fff6db77d27aa1eebd2ea1896d
test "$(stat -c %s "$ROOT/core-1.so")" = 5454360
echo PUBLIC_REPRODUCIBLE_LINUX_CORE_MATCHED_PRIOR_TWO_BUILDS
readelf -Wh -Wl -Wd -WV "$ROOT/core-1.so"
readelf -h "$ROOT/core-1.so" | grep -q 'Advanced Micro Devices X86-64'
readelf -lW "$ROOT/core-1.so" | grep -E 'GNU_STACK.*RW[[:space:]]'
readelf -lW "$ROOT/core-1.so" | grep -q GNU_RELRO
readelf -d "$ROOT/core-1.so" | grep -q BIND_NOW
nm -D "$ROOT/core-1.so" > "$ROOT/exports.txt"
grep -q 'PyInit__pydantic_core$' "$ROOT/exports.txt"
# The native core is tested using the exact publicly reviewed source Python
# wrappers and pinned pure typing_extensions; no pip install or auto download.
mkdir "$ROOT/demo"
cp -r "$ROOT/vendored/source/python/pydantic_core" "$ROOT/demo/"
cp "$ROOT/core-1.so" "$ROOT/demo/pydantic_core/_pydantic_core.cpython-314-x86_64-linux-gnu.so"
run "$PY" -I -S -B "$RECIPE/project_typing_extension.py" "$ROOT/typing" "$ROOT/demo"
run "$PY" -I -S -B "$RECIPE/public_linux_core_demo.py" "$ROOT/demo"
echo "PUBLIC_REBUILT_LINUX_CORE_QUALIFIED $(sha256sum "$ROOT/core-1.so" | cut -d' ' -f1)"
# Exact transfer is authorized only by a separate owner approval. The
# actual export follows exact hash match and strict runtime success.
 /usr/bin/python3 -I -S -B "$RECIPE/export_public_linux_core.py" "$ROOT/core-1.so" "$RUNNER_TEMP/exact-public-linux-core-transfer"
