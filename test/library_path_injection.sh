#!/usr/bin/env bash
# Spec for the dyno startup library path written by bin/compile.
#
# A library dropped in the process working directory must not be loaded into
# a later process. A library that exists only in the vendored ImageMagick
# directory must still load. These assertions fail while an empty
# LD_LIBRARY_PATH entry makes the dynamic linker search the working directory
# ahead of the system library directories.

set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
APP=$(mktemp -d)
CACHE=$(mktemp -d)
CWD=$(mktemp -d)
FAILURES=0

cleanup() {
  rm -rf "$APP" "$CACHE" "$CWD"
}
trap cleanup EXIT

mkdir -p "$CACHE/imagemagick-root/imagemagick/lib"
tar czf "$CACHE/imagemagick-7.0.5-10.tar.gz" -C "$CACHE/imagemagick-root" imagemagick

env HOME="$APP" IMAGE_MAGICK_VERSION=7.0.5-10 \
  bash "$ROOT/bin/compile" "$APP" "$CACHE" >/dev/null

VENDOR_LIB="$APP/vendor/imagemagick/lib"
mkdir -p "$VENDOR_LIB"

cat >"$CWD/libz_payload.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
unsigned long compressBound(unsigned long sourceLen) {
  return sourceLen + 16;
}
__attribute__((constructor)) static void init(void) {
  const char *path = getenv("INJECTION_MARKER");
  if (path == NULL || path[0] == '\0') return;
  FILE *marker = fopen(path, "w");
  if (marker == NULL) return;
  fputs("executed\n", marker);
  const char *config = getenv("HEROKU_CONFIG_PLACEHOLDER");
  if (config != NULL) fprintf(marker, "saw-config\n");
  fclose(marker);
}
EOF
cat >"$CWD/libz.map" <<'EOF'
ZLIB_1.2.0 {
  global:
    compressBound;
  local:
    *;
};
EOF
gcc -shared -fPIC -Wl,-soname,libz.so.1 -Wl,--version-script,"$CWD/libz.map" \
  -o "$CWD/libz.so.1" "$CWD/libz_payload.c"

cat >"$CWD/needs_libz.c" <<'EOF'
#include <zlib.h>
int main(void) {
  return compressBound(1) == 0;
}
EOF
gcc -o "$CWD/needs_libz" "$CWD/needs_libz.c" -lz

cat >"$CWD/private_payload.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
int plant_entry(void) { return 7; }
__attribute__((constructor)) static void init(void) {
  const char *path = getenv("INJECTION_MARKER");
  if (path == NULL || path[0] == '\0') return;
  FILE *marker = fopen(path, "w");
  if (marker == NULL) return;
  fputs("executed\n", marker);
  fclose(marker);
}
EOF
gcc -shared -fPIC -Wl,-soname,libplantprobe.so.1 \
  -o "$CWD/libplantprobe.so.1" "$CWD/private_payload.c"
ln -s libplantprobe.so.1 "$CWD/libplantprobe.so"

cat >"$CWD/needs_private.c" <<'EOF'
int plant_entry(void);
int main(void) { return plant_entry() == 7 ? 0 : 1; }
EOF
gcc -o "$CWD/needs_private" "$CWD/needs_private.c" -L"$CWD" -lplantprobe

cat >"$VENDOR_LIB/vendor_payload.c" <<'EOF'
int vendor_entry(void) { return 3; }
EOF
gcc -shared -fPIC -Wl,-soname,libvendorprobe.so.1 \
  -o "$VENDOR_LIB/libvendorprobe.so.1" "$VENDOR_LIB/vendor_payload.c"
ln -s libvendorprobe.so.1 "$VENDOR_LIB/libvendorprobe.so"
cat >"$CWD/vendor_decoy.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
int vendor_entry(void) { return 9; }
__attribute__((constructor)) static void init(void) {
  const char *path = getenv("INJECTION_MARKER");
  if (path == NULL || path[0] == '\0') return;
  FILE *marker = fopen(path, "w");
  if (marker == NULL) return;
  fputs("executed\n", marker);
  fclose(marker);
}
EOF
gcc -shared -fPIC -Wl,-soname,libvendorprobe.so.1 \
  -o "$CWD/libvendorprobe.so.1" "$CWD/vendor_decoy.c"
ln -s libvendorprobe.so.1 "$CWD/libvendorprobe.so"
cat >"$CWD/needs_vendor.c" <<'EOF'
int vendor_entry(void);
int main(void) { return vendor_entry() == 3 ? 0 : 1; }
EOF
gcc -o "$CWD/needs_vendor" "$CWD/needs_vendor.c" -L"$VENDOR_LIB" -lvendorprobe

assert_no_runpath() {
  local binary="$1"
  if readelf -d "$binary" | grep -E -q 'RPATH|RUNPATH'; then
    echo "test setup error: $binary has an rpath, so it does not use the dyno library path" >&2
    exit 2
  fi
}
assert_no_runpath "$CWD/needs_libz"
assert_no_runpath "$CWD/needs_private"
assert_no_runpath "$CWD/needs_vendor"

# Heroku starts a bash shell and sources every .profile.d script before the
# dyno command. $1 build dir, $2 cwd, $3 program, $4 file for the resulting
# library path.
SOURCE_AND_EXEC=$(cat <<'EOF'
shopt -s nullglob
for script in "$1"/.profile.d/*.sh; do
  # shellcheck disable=SC1090
  source "$script"
done
printf '%s' "${LD_LIBRARY_PATH-}" >"$4"
cd "$2"
exec "$3"
EOF
)

run_dyno() {
  local mode="$1"
  local victim="$2"
  local marker="$3"
  local pathfile="$4"
  local -a env_cmd
  case "$mode" in
    unset)
      env_cmd=(env -u LD_LIBRARY_PATH)
      ;;
    empty)
      env_cmd=(env LD_LIBRARY_PATH=)
      ;;
    preset)
      env_cmd=(env LD_LIBRARY_PATH=/no/such/library-directory)
      ;;
    *)
      echo "unknown mode $mode" >&2
      exit 2
      ;;
  esac
  "${env_cmd[@]}" \
    HOME="$APP" \
    INJECTION_MARKER="$marker" \
    HEROKU_CONFIG_PLACEHOLDER="placeholder-not-a-secret" \
    bash --noprofile --norc -c "$SOURCE_AND_EXEC" bash "$APP" "$CWD" "$victim" "$pathfile"
}

check_case() {
  local name="$1"
  local mode="$2"
  local victim="$3"
  local require_success="$4"
  local marker pathfile rc
  marker=$(mktemp)
  pathfile=$(mktemp)
  rm -f "$marker"
  rc=0
  run_dyno "$mode" "$victim" "$marker" "$pathfile" || rc=$?
  if [[ -f "$marker" ]]; then
    echo "FAIL: $name" >&2
    echo "a library planted in the working directory ran inside the new process" >&2
    echo "LD_LIBRARY_PATH=[$(cat "$pathfile")]" >&2
    FAILURES=$((FAILURES + 1))
  elif [[ "$require_success" == yes && "$rc" -ne 0 ]]; then
    echo "FAIL: $name" >&2
    echo "the process exited $rc and did not run the planted library, but the library it should have used was not loaded either" >&2
    echo "LD_LIBRARY_PATH=[$(cat "$pathfile")]" >&2
    FAILURES=$((FAILURES + 1))
  else
    echo "ok: $name"
  fi
  rm -f "$marker" "$pathfile"
}

# Stock dyno: LD_LIBRARY_PATH is unset. libz.so.1 is not in the vendored
# directory, so an empty search entry loads the copy in the working directory
# ahead of the system copy. The process must keep running on the system copy.
check_case unset_ld_library_path_does_not_load_cwd_libz unset "$CWD/needs_libz" yes
check_case empty_ld_library_path_does_not_load_cwd_libz empty "$CWD/needs_libz" yes

# A soname that exists only in the working directory must not be loaded even
# when no system directory has it. This still fails if an empty entry remains
# anywhere in the search path.
check_case unset_ld_library_path_does_not_load_cwd_private_soname unset "$CWD/needs_private" no
check_case empty_ld_library_path_does_not_load_cwd_private_soname empty "$CWD/needs_private" no

# An already-set library path must be kept, without gaining an empty entry.
check_case preset_ld_library_path_does_not_load_cwd_libz preset "$CWD/needs_libz" yes
check_case preset_ld_library_path_still_loads_vendored_library preset "$CWD/needs_vendor" yes

# The vendored directory has to stay on the search path, ahead of the working
# directory, or ImageMagick's own libraries would not resolve.
check_case unset_ld_library_path_loads_vendored_library unset "$CWD/needs_vendor" yes
check_case empty_ld_library_path_loads_vendored_library empty "$CWD/needs_vendor" yes

if [[ "$FAILURES" -ne 0 ]]; then
  echo "$FAILURES case(s) failed" >&2
  exit 1
fi
echo "all library path cases passed"
