#!/usr/bin/env bash
# Security property: an 8-bit, one-plane PCX (or DCX page) whose 256-color
# trailing palette is missing or short must not expose unread process memory
# in the converted image.
#
# The buildpack installs the ImageMagick release named in bin/compile and
# writes the policy in that script. This test runs bin/compile, then converts
# crafted images with the installed binary, library path, and policy.
#
# A passing run means every case is either refused (no image written) or the
# output pixels contain only colors that were actually present in the file:
# the 16 header-palette entries, or black where an unread slot was zeroed.
# Stack bytes that were never in the file fail the test.
#
# Usage (from the repository root):
#   bash test/pcx_palette_disclosure.sh

set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
COMPILE="$ROOT/bin/compile"

if [[ ! -f "$COMPILE" ]]; then
  echo "missing buildpack compile script: $COMPILE" >&2
  exit 2
fi

VERSION=$(sed -n 's/^IMAGE_MAGICK_VERSION="${IMAGE_MAGICK_VERSION:-\(.*\)}".*/\1/p' "$COMPILE")
if [[ -z "$VERSION" ]]; then
  echo "could not read the default IMAGE_MAGICK_VERSION from bin/compile" >&2
  exit 2
fi

WORK=$(mktemp -d)
BUILD_DIR="$WORK/build"
CACHE_DIR="$WORK/cache"
CASES="$WORK/cases"
mkdir -p "$BUILD_DIR" "$CACHE_DIR" "$CASES"

cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

# bin/compile downloads ImageMagick-$VERSION.tar.xz. The historical release
# host no longer serves that file (it returns a non-archive page). When that
# happens, fetch the same version tag from the ImageMagick source repository
# so the test still compiles the release the buildpack pins.
install_wget_wrapper() {
  local bindir="$WORK/bin"
  mkdir -p "$bindir"
  cat > "$bindir/wget" <<'EOF'
#!/usr/bin/env bash
real=/usr/bin/wget
url=""
outdir="."
args=("$@")
i=0
while [[ $i -lt ${#args[@]} ]]; do
  arg="${args[$i]}"
  case "$arg" in
    -P)
      i=$((i + 1))
      outdir="${args[$i]}"
      ;;
    -P*)
      outdir="${arg#-P}"
      ;;
    -*)
      ;;
    *)
      url="$arg"
      ;;
  esac
  i=$((i + 1))
done
if [[ -z "$url" ]]; then
  echo "wget wrapper: no URL" >&2
  exit 1
fi
mkdir -p "$outdir"
filename=$(basename "$url")
dest="$outdir/$filename"
if ! "$real" -q -O "$dest" "$url"; then
  rm -f "$dest"
fi
if ! tar -tf "$dest" >/dev/null 2>&1; then
  rm -f "$dest"
  version=$(printf '%s' "$filename" | sed -n 's/^ImageMagick-\(.*\)\.tar\.xz$/\1/p')
  if [[ -z "$version" ]]; then
    echo "wget wrapper: cannot derive version from $filename" >&2
    exit 1
  fi
  echo "upstream tarball for ImageMagick-$version is not an archive; using the matching source tag" >&2
  curl -fsSL -L "https://github.com/ImageMagick/ImageMagick/archive/refs/tags/${version}.tar.gz" -o "$dest"
fi
tar -tf "$dest" >/dev/null
EOF
  chmod +x "$bindir/wget"
}

install_wget_wrapper

echo "-----> Building ImageMagick $VERSION with bin/compile"
# HOME is the slug root at dyno boot. Point it at the build directory so the
# profile paths match the tree bin/compile just installed.
export HOME="$BUILD_DIR"
export MAKEFLAGS="${MAKEFLAGS:--j$(nproc)}"
export PATH="$WORK/bin:$PATH"
(
  cd "$WORK"
  bash "$COMPILE" "$BUILD_DIR" "$CACHE_DIR"
) >"$WORK/compile.log" 2>&1 || true

PROFILE="$BUILD_DIR/.profile.d/imagemagick.sh"
if [[ ! -f "$PROFILE" ]]; then
  echo "bin/compile did not write $PROFILE" >&2
  tail -n 40 "$WORK/compile.log" >&2
  exit 2
fi
# The profile expands LD_LIBRARY_PATH. A dyno does not run with nounset, and
# that variable is often unset; match that when loading the profile.
set +u
# shellcheck disable=SC1090
source "$PROFILE"
set -u

if ! command -v convert >/dev/null 2>&1; then
  echo "convert is not on PATH after sourcing the buildpack profile" >&2
  tail -n 40 "$WORK/compile.log" >&2
  exit 2
fi

python3 - "$CASES" "$VERSION" <<'PY'
import os
import struct
import subprocess
import sys

cases_dir, version = sys.argv[1], sys.argv[2]
# Header palette repeated for all 16 entries. Not black, so a zero-filled
# unread slot stays distinguishable from a color the file actually stored.
sentinel = (0x5A, 0xA5, 0x3C)
allowed = {sentinel, (0, 0, 0)}

def pcx_bytes(version_byte, encoding, width, trailer=None):
    palette = bytearray()
    for _ in range(16):
        palette += bytes(sentinel)
    header = bytearray()
    header += struct.pack("<BBBB", 0x0A, version_byte, encoding, 8)
    header += struct.pack("<HHHH", 0, 0, width - 1, 0)
    header += struct.pack("<HH", 72, 72)
    header += palette
    header += struct.pack("<BB", 0, 1)  # reserved, one plane
    header += struct.pack("<H", width)  # bytes per line
    header += struct.pack("<HHH", 1, 0, 0)
    header += bytes(54)
    if len(header) != 128:
        raise SystemExit("PCX header must be 128 bytes, got %s" % len(header))
    # Indexes below 0xC0 are legal RLE literals and raw bytes alike.
    pixels = bytes(range(width))
    blob = bytes(header) + pixels
    if trailer is not None:
        blob += trailer
    return blob

def dcx_bytes(pcx):
    # Reader consumes little-endian offsets until a zero offset.
    return struct.pack("<III", 987654321, 12, 0) + pcx

width = 48
samples = {
    "pcx-v5-no-palette.pcx": pcx_bytes(5, 0, width),
    "pcx-v5-rle-no-palette.pcx": pcx_bytes(5, 1, width),
    "pcx-v5-short-palette.pcx": pcx_bytes(5, 0, width, bytes([0x0C]) + bytes(30)),
    "pcx-v3-no-palette.pcx": pcx_bytes(3, 0, width),
    "dcx-v5-no-palette.dcx": dcx_bytes(pcx_bytes(5, 0, width)),
}

def parse_ppm(data):
    """Return RGB tuples from a binary PPM, or None if it is not one.

    ImageMagick writes 8-bit samples for this image. A 16-bit PPM is accepted
    too: each sample is the byte value times 257, which is how this release
    scales a palette byte into a 16-bit quantum.
    """
    if not data.startswith(b"P6"):
        return None
    index = 0
    tokens = []
    while len(tokens) < 4 and index < len(data):
        while index < len(data) and data[index] in b" \t\r\n":
            index += 1
        start = index
        while index < len(data) and data[index] not in b" \t\r\n":
            index += 1
        if start == index:
            return None
        tokens.append(data[start:index])
    if len(tokens) != 4 or tokens[0] != b"P6":
        return None
    try:
        width_px = int(tokens[1])
        height_px = int(tokens[2])
        maxval = int(tokens[3])
    except ValueError:
        return None
    if index < len(data) and data[index] in b" \t\r\n":
        index += 1
    channels = 3
    sample = 2 if maxval > 255 else 1
    need = width_px * height_px * channels * sample
    payload = data[index:index + need]
    if len(payload) != need or width_px < 1 or height_px < 1:
        return None
    pixels = []
    if sample == 1:
        for offset in range(0, len(payload), 3):
            pixels.append(tuple(payload[offset:offset + 3]))
        return pixels
    if maxval != 65535:
        return None
    for offset in range(0, len(payload), 6):
        rgb = []
        for channel in range(3):
            quantum = int.from_bytes(payload[offset + 2 * channel:offset + 2 * channel + 2], "big")
            if quantum == 0:
                rgb.append(0)
            elif quantum % 257 == 0:
                rgb.append(quantum // 257)
            else:
                rgb.append(-1)
        pixels.append(tuple(rgb))
    return pixels

failures = []
for name, blob in samples.items():
    src = os.path.join(cases_dir, name)
    dst = src + ".ppm"
    with open(src, "wb") as handle:
        handle.write(blob)
    if os.path.exists(dst):
        os.remove(dst)
    proc = subprocess.run(
        ["convert", src, dst],
        capture_output=True,
    )
    written = os.path.exists(dst) and os.path.getsize(dst) > 0
    if not written:
        print("PASS %s (no image written, exit %s)" % (name, proc.returncode))
        continue
    pixels = parse_ppm(open(dst, "rb").read())
    if not pixels:
        failures.append("%s: conversion wrote a file that is not a PPM image" % name)
        continue
    foreign = []
    for index, color in enumerate(pixels):
        if index < 16:
            continue
        if color not in allowed:
            foreign.append((index, color))
    if foreign:
        shown = ", ".join(
            "pixel %s rgb%s" % (index, color) for index, color in foreign[:4]
        )
        failures.append(
            "%s: palette indexes above 16 contain %s color(s) that were not in the file (%s)"
            % (name, len(foreign), shown)
        )
        print("FAIL %s" % name)
    else:
        print("PASS %s (output colors are only the header palette or zero)" % name)

if failures:
    print("ImageMagick %s disclosed unread palette bytes:" % version, file=sys.stderr)
    for line in failures:
        print(" - " + line, file=sys.stderr)
    sys.exit(1)
print("no unread palette bytes in converted images")
PY
status=$?
exit "$status"
