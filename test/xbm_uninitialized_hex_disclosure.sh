#!/usr/bin/env bash
# Security property: pixels produced from an X bitmap are determined by the
# file contents. A character outside the XBM reader's initialized hex set must
# not copy process stack memory into the output image.
#
# The buildpack installs ImageMagick and leaves the XBM coder enabled. This
# test runs that installation. It fails while an uninitialized hex lookup is
# stored into pixel bytes, and passes once conversion no longer discloses
# stack memory (including when the XBM coder is refused before writing pixels).
#
# Usage, from the repository root:
#   bash test/xbm_uninitialized_hex_disclosure.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNS=8

work="$(mktemp -d)"
build="$(mktemp -d)"
cache="$(mktemp -d)"
trap 'rm -rf "$work" "$build" "$cache"' EXIT

# bin/compile downloads ImageMagick from www.imagemagick.org, which no longer
# serves these release tarballs. Fetch the same filename from the public
# release archive when that URL fails, then let bin/compile compile it.
mkdir -p "$work/bin"
cat > "$work/bin/wget" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
real=/usr/bin/wget
if "$real" "$@"; then
  exit 0
fi
url=""
dest="."
prev=""
for arg in "$@"; do
  if [[ "$prev" == "-P" ]]; then
    dest="$arg"
  fi
  case "$arg" in
    -P*)
      if [[ "$arg" != "-P" ]]; then
        dest="${arg#-P}"
      fi
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
  prev="$arg"
done
file="${url##*/}"
case "$file" in
  ImageMagick-*.tar.*)
    mkdir -p "$dest"
    exec "$real" -O "$dest/$file" \
      "https://download.imagemagick.org/archive/releases/$file"
    ;;
esac
exit 1
EOF
chmod +x "$work/bin/wget"

export PATH="$work/bin:$PATH"
export MAKEFLAGS="${MAKEFLAGS:--j$(nproc)}"

# The compile script extracts the tarball into the current directory.
cd "$work"
if ! bash "$ROOT/bin/compile" "$build" "$cache" >"$work/compile.log" 2>&1; then
  echo "FAIL: bin/compile failed" >&2
  tail -n 80 "$work/compile.log" >&2
  exit 1
fi

install="$build/vendor/imagemagick"
convert="$install/bin/convert"
if [[ ! -x "$convert" ]]; then
  echo "FAIL: buildpack did not install convert at $convert" >&2
  exit 1
fi

export PATH="$install/bin:${PATH}"
export LD_LIBRARY_PATH="$install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}:/usr/local/lib"
export MAGICK_CONFIGURE_PATH="$install"

# Version 11 ("static char") and version 10 ("static short") both store
# XBMInteger's result. The payload includes G, the character named by the
# finding, and other bytes outside the initialized hex set, which share that
# lookup.
cat > "$work/char.xbm" <<'EOF'
#define craft_width 56
#define craft_height 1
static char craft_bits[] = {
0xG1, 0xZ1, 0xg1, 0x/1, 0x?1, 0x@1, 0x#1
};
EOF
cat > "$work/short.xbm" <<'EOF'
#define craft_width 16
#define craft_height 1
static short craft_bits[] = {
0xZ1
};
EOF
cat > "$work/valid.xbm" <<'EOF'
#define craft_width 8
#define craft_height 1
static char craft_bits[] = {
0xA5
};
EOF

# Print "refused" or "ok <sha256>". A refusal that still writes pixel bytes
# is a failure: the disclosure must not land before the coder is rejected.
classify() {
  local src="$1"
  local out err
  out="$(mktemp)"
  err="$(mktemp)"
  if "$convert" "$src" -depth 8 gray:- >"$out" 2>"$err"; then
    if [[ ! -s "$out" ]]; then
      echo "FAIL: $src converted successfully but produced no pixels" >&2
      cat "$err" >&2 || true
      rm -f "$out" "$err"
      exit 1
    fi
    echo "ok $(sha256sum "$out" | awk '{print $1}')"
  else
    if [[ -s "$out" ]]; then
      echo "FAIL: $src wrote image bytes and then convert failed" >&2
      cat "$err" >&2 || true
      rm -f "$out" "$err"
      exit 1
    fi
    echo "refused"
  fi
  rm -f "$out" "$err"
}

# Every run of one file must agree. Divergent pixel bytes mean the reader
# folded process memory into the image.
assert_stable() {
  local src="$1"
  local first="" current="" i
  for ((i = 1; i <= RUNS; i++)); do
    current="$(classify "$src")"
    if [[ -z "$first" ]]; then
      first="$current"
    elif [[ "$current" != "$first" ]]; then
      echo "FAIL: $src disclosed unstable pixel data" >&2
      echo "  run 1: $first" >&2
      echo "  run $i: $current" >&2
      exit 1
    fi
  done
  echo "$src $first"
}

char_result="$(assert_stable "$work/char.xbm")"
short_result="$(assert_stable "$work/short.xbm")"
valid_result="$(assert_stable "$work/valid.xbm")"

echo "$char_result"
echo "$short_result"
echo "$valid_result"

# When the XBM coder still runs, a fully defined bitmap must convert. That
# distinguishes a real refusal of the coder from a broken install.
if [[ "$char_result" == *" ok "* || "$short_result" == *" ok "* ]]; then
  case "$valid_result" in
    *" ok "*) ;;
    *)
      echo "FAIL: defined XBM did not convert while other XBM files did" >&2
      exit 1
      ;;
  esac
fi

echo "PASS: X bitmap conversion did not disclose stack bytes"
