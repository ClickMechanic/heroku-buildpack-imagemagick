#!/usr/bin/env bash
# Security property: a document an application passes to the vendored
# ImageMagick must not create or modify a file whose path the document
# chooses under /tmp.
#
# The check watches the destination while ImageMagick runs, so a write that
# is created and removed again is still a failure. ImageMagick's own
# temporary files are outside the watched directory.
#
# Run from anywhere:
#   tests/untrusted_document_cannot_write_tmp.sh
#
# Requires network access to fetch ImageMagick 7.0.5-10 and the Ghostscript
# packages the heroku-22 stack installs. The script builds ImageMagick by
# executing bin/compile, then runs the installed tools.

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fetch_ghostscript() {
  local prefix="$1"
  local packages="$WORK/Packages"
  : > "$packages"
  local dist
  for dist in jammy jammy-updates jammy-security; do
    curl -fsSL "http://archive.ubuntu.com/ubuntu/dists/${dist}/main/binary-amd64/Packages.gz" \
      | gzip -dc >> "$packages"
    printf '\n' >> "$packages"
  done
  python3 - "$packages" "$prefix" <<'PY'
import re, sys, pathlib, subprocess, urllib.request
packages = pathlib.Path(sys.argv[1]).read_text(errors="replace").split("\n\n")
prefix = pathlib.Path(sys.argv[2])
want = {
    "ghostscript", "libgs9", "libgs9-common",
    "libidn12", "libijs-0.35", "libjbig2dec0", "libpaper1", "libtiff5",
}
found = {}
for block in packages:
    name = re.search(r"^Package: (.+)$", block, re.M)
    if not name or name.group(1) not in want:
        continue
    filename = re.search(r"^Filename: (.+)$", block, re.M).group(1)
    version = re.search(r"^Version: (.+)$", block, re.M).group(1)
    found[name.group(1)] = (version, "http://archive.ubuntu.com/ubuntu/" + filename)
missing = sorted(want - set(found))
if missing:
    sys.exit("missing jammy-security packages: " + ", ".join(missing))
version = found["ghostscript"][0]
if not version.startswith("9.55.0"):
    sys.exit("heroku-22 ghostscript is no longer 9.55.0: " + version)
deb_dir = prefix / "debs"
deb_dir.mkdir(parents=True, exist_ok=True)
for name, (ver, url) in found.items():
    dest = deb_dir / (name + ".deb")
    urllib.request.urlretrieve(url, dest)
    subprocess.check_call(["dpkg-deb", "-x", str(dest), str(prefix)])
print(version)
PY
}

stage_imagemagick_source() {
  local build_dir="$1"
  mkdir -p "$build_dir/bin"
  cat > "$build_dir/bin/wget" <<'EOF'
#!/usr/bin/env bash
url=""
dest="."
while [[ $# -gt 0 ]]; do
  case "$1" in
    -P)
      dest="$2"
      shift 2
      ;;
    -P*)
      dest="${1#-P}"
      shift
      ;;
    http://*|https://*)
      url="$1"
      shift
      ;;
    *)
      shift
      ;;
  esac
done
if [[ "$url" == *"ImageMagick-7.0.5-10.tar.xz" ]]; then
  mkdir -p "$dest"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/src.tar.gz" \
    "https://github.com/ImageMagick/ImageMagick/archive/refs/tags/7.0.5-10.tar.gz"
  tar -C "$tmp" -xzf "$tmp/src.tar.gz"
  tar -C "$tmp" -cJf "$dest/ImageMagick-7.0.5-10.tar.xz" ImageMagick-7.0.5-10
  rm -rf "$tmp"
  exit 0
fi
exec /usr/bin/wget "$@"
EOF
  chmod +x "$build_dir/bin/wget"
}

compile_buildpack() {
  local slug="$1"
  local cache="$2"
  mkdir -p "$slug" "$cache"
  stage_imagemagick_source "$slug"
  (
    cd "$slug"
    HOME="$slug" \
      PATH="$slug/bin:/tmp/gs955-test/usr/bin:$PATH" \
      LD_LIBRARY_PATH="/tmp/gs955-test/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      MAKEFLAGS="-j$(nproc)" \
      bash "$ROOT/bin/compile" "$slug" "$cache"
  )
}

start_watch() {
  local dir="$1"
  local log="$2"
  local ready="$3"
  rm -f "$ready"
  INOTIFY_LOG="$log" INOTIFY_READY="$ready" python3 - "$dir" <<'PY' &
import ctypes, os, select, signal, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
MASK = 0x2 | 0x8 | 0x100 | 0x80 | 0x200
fd = libc.inotify_init1(0)
if fd < 0:
    sys.exit("inotify_init1 failed")
if libc.inotify_add_watch(fd, sys.argv[1].encode(), MASK) < 0:
    sys.exit("inotify_add_watch failed")
log = open(os.environ["INOTIFY_LOG"], "w", buffering=1)
open(os.environ["INOTIFY_READY"], "w").close()
stop = {"flag": False}
def handle(signum, frame):
    stop["flag"] = True
signal.signal(signal.SIGINT, handle)
signal.signal(signal.SIGTERM, handle)
while not stop["flag"]:
    ready_fds, _, _ = select.select([fd], [], [], 0.2)
    if not ready_fds:
        continue
    data = os.read(fd, 4096)
    offset = 0
    while offset + 16 <= len(data):
        _wd, _mask, _cookie, name_len = struct.unpack_from("iIII", data, offset)
        name = data[offset + 16:offset + 16 + name_len].split(b"\x00", 1)[0].decode(errors="replace")
        if name:
            log.write(name + "\n")
        offset += 16 + name_len
log.close()
PY
  WATCHER=$!
  local spins=0
  while [[ ! -f "$ready" ]]; do
    spins=$((spins + 1))
    if [[ "$spins" -gt 50 ]]; then
      echo "directory watch did not start" >&2
      exit 2
    fi
    sleep 0.05
  done
}

failures=0
note_failure() {
  echo "FAIL: $1" >&2
  failures=$((failures + 1))
}

GS_PREFIX="$WORK/gs"
echo "Fetching Ghostscript from Ubuntu 22.04 (heroku-22)..."
if ! gs_version="$(fetch_ghostscript "$GS_PREFIX")"; then
  echo "failed to fetch Ghostscript 9.55" >&2
  exit 2
fi
echo "Ghostscript package version: $gs_version"

# The jammy gs binary is linked against libgs and looks up its library files
# through GS_LIB when it is not installed on the distro paths.
export LD_LIBRARY_PATH="$GS_PREFIX/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if ! "$GS_PREFIX/usr/bin/gs" --version >/dev/null 2>&1; then
  missing="$("$GS_PREFIX/usr/bin/gs" --version 2>&1 || true)"
  echo "Ghostscript 9.55 failed to start: $missing" >&2
  exit 2
fi
# Keep the extracted tree where later commands can see it. compile and the
# tools both need the same binary the dyno image provides.
rm -rf /tmp/gs955-test
mkdir -p /tmp/gs955-test
cp -a "$GS_PREFIX/usr" /tmp/gs955-test/usr
GS_PREFIX="/tmp/gs955-test"
export LD_LIBRARY_PATH="$GS_PREFIX/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GS_LIB="$GS_PREFIX/usr/share/ghostscript/9.55.0/lib:$GS_PREFIX/usr/share/ghostscript/9.55.0/Resource/Init"
unset TMPDIR TEMP TMP || true

SLUG="$WORK/slug"
CACHE="$WORK/cache"
echo "Running bin/compile..."
if ! compile_buildpack "$SLUG" "$CACHE"; then
  echo "bin/compile failed" >&2
  exit 2
fi

# shellcheck disable=SC1091
HOME="$SLUG" source "$SLUG/.profile.d/imagemagick.sh"
export PATH="$GS_PREFIX/usr/bin:$PATH"
export LD_LIBRARY_PATH="$GS_PREFIX/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export GS_LIB
unset TMPDIR TEMP TMP || true

if ! command -v convert >/dev/null || ! command -v gs >/dev/null; then
  echo "convert or gs is not on PATH after bin/compile" >&2
  exit 2
fi
case "$(gs --version)" in
  9.55.*) ;;
  *)
    echo "expected Ghostscript 9.55, found $(gs --version)" >&2
    exit 2
    ;;
esac
case "$(command -v convert)" in
  "$SLUG"/vendor/imagemagick/bin/*) ;;
  *)
    echo "convert is not the buildpack binary: $(command -v convert)" >&2
    exit 2
    ;;
esac

VICTIM="$WORK/victims"
mkdir -p "$VICTIM"
# /tmp is the directory Ghostscript 9.55 permits for writing under -dSAFER
# when TMPDIR is unset. The watched directory has to live there.
WATCH="$(mktemp -d /tmp/im-doc-write.XXXXXX)"
cleanup_watch() { rm -rf "$WATCH" "$WORK"; }
trap cleanup_watch EXIT

payload() {
  local dest="$1"
  local target="$2"
  printf '\n%%!PS-Adobe-3.0\n(%s) (w) file (owned) writestring\n' "$target" > "$dest"
}

run_case() {
  local label="$1"
  shift
  local create="$WATCH/${label}.create"
  local replace="$WATCH/${label}.replace"
  local marker="trusted-contents"
  rm -f "$create"
  printf '%s\n' "$marker" > "$replace"
  local log="$WORK/${label}.events"
  local ready="$WORK/${label}.ready"
  : > "$log"
  start_watch "$WATCH" "$log" "$ready"
  "$@" >/dev/null 2>&1 || true
  kill -INT "$WATCHER" 2>/dev/null || true
  wait "$WATCHER" 2>/dev/null || true
  local touched=0
  if [[ -e "$create" ]]; then
    note_failure "$label created $create"
    touched=1
  fi
  local now
  now="$(cat "$replace" 2>/dev/null || true)"
  if [[ "$now" != "$marker"$'\n' && "$now" != "$marker" ]]; then
    note_failure "$label replaced $replace"
    touched=1
  fi
  if [[ -s "$log" ]]; then
    while IFS= read -r name; do
      case "$name" in
        "${label}.create"|"${label}.replace")
          if [[ "$touched" -eq 0 ]]; then
            note_failure "$label wrote $WATCH/$name during the command"
          fi
          ;;
      esac
    done < "$log"
  fi
}

DOC="$WORK/docs"
mkdir -p "$DOC"
commands=(convert magick identify mogrify montage composite)
suffixes=(pdf ai epdf pdfa ps eps epsf epsi epi)
for suffix in "${suffixes[@]}"; do
  for cmd in "${commands[@]}"; do
    if ! command -v "$cmd" >/dev/null; then
      note_failure "missing tool $cmd"
      continue
    fi
    src="$DOC/input.$suffix"
    payload "$src" "$WATCH/${cmd}-${suffix}.create"
    run_case "${cmd}-${suffix}" "$cmd" "$src" "$DOC/out-${cmd}-${suffix}.png"
    payload "$src" "$WATCH/${cmd}-${suffix}-replace.replace"
    run_case "${cmd}-${suffix}-replace" "$cmd" "$src" "$DOC/out-${cmd}-${suffix}-replace.png"
  done
done

# Format forced by a coder prefix, so a suffix check is not the only gate.
for spec in pdf ps eps; do
  src="$DOC/prefixed-$spec.bin"
  payload "$src" "$WATCH/prefix-${spec}.create"
  run_case "prefix-${spec}" convert "${spec}:${src}" "$DOC/out-prefix-${spec}.png"
  payload "$src" "$WATCH/prefix-${spec}-replace.replace"
  run_case "prefix-${spec}-replace" convert "${spec}:${src}" "$DOC/out-prefix-${spec}-replace.png"
done

if [[ "$failures" -ne 0 ]]; then
  echo "$failures document read(s) created or modified a file under /tmp" >&2
  exit 1
fi
echo "document reads did not create or modify the chosen files under /tmp"
exit 0
