#!/bin/bash
# Security property: an https image filename that contains shell metacharacters
# must not run a shell command when the ImageMagick installed by bin/compile
# reads it. The installed coder policy is part of that build.
#
# This test fails while that command runs. It passes once a read of such a
# filename no longer executes the injected command.
#
# Untested readers: animate, display, and import exit with usage text before
# ReadImage when given only a filename and no display, so they never reach
# the delegate. conjure is included; with one filename it treats the argument
# as an MSL script rather than an https image.

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORKDIR="$(mktemp -d)"
BUILD_DIR="$WORKDIR/build"
CACHE_DIR="$WORKDIR/cache"
SHIM_DIR="$WORKDIR/shim"
MARKER_DIR="$WORKDIR/markers"
mkdir -p "$BUILD_DIR" "$CACHE_DIR" "$SHIM_DIR" "$MARKER_DIR"

cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

# bin/compile downloads a release tarball that imagemagick.org no longer
# serves for this pin. When that download fails, fetch the same version tag
# from the ImageMagick git repository and save it under the name compile
# expects. GNU tar detects the archive type from the contents.
cat > "$SHIM_DIR/wget" << 'EOF'
#!/bin/bash
real=/usr/bin/wget
dest="."
url=""
extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    -P)
      dest="$2"
      shift 2
      ;;
    -P*)
      dest="${1#-P}"
      shift
      ;;
    -O)
      extra+=("$1" "$2")
      shift 2
      ;;
    -*)
      extra+=("$1")
      shift
      ;;
    *)
      url="$1"
      shift
      ;;
  esac
done
mkdir -p "$dest"
if "$real" ${extra[@]+"${extra[@]}"} -P "$dest" "$url"; then
  exit 0
fi
base="$(basename "$url")"
version="${base#ImageMagick-}"
version="${version%.tar.xz}"
target="$dest/$base"
rm -f "$target"
if [ -z "$version" ] || [ "$base" != "ImageMagick-${version}.tar.xz" ]; then
  exit 1
fi
"$real" -O "$target" "https://github.com/ImageMagick/ImageMagick/archive/refs/tags/${version}.tar.gz"
EOF
chmod +x "$SHIM_DIR/wget"

export PATH="$SHIM_DIR:/usr/bin:/bin"
# The profile script compile writes expands $HOME at build time and points
# MAGICK_CONFIGURE_PATH at $HOME/vendor/imagemagick, which is the dyno layout.
export HOME="$BUILD_DIR"
export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}"
# Obvious placeholder. The injected command must not be able to read it.
export TEST_DYNO_CONFIG="placeholder-not-a-secret"

echo "Running bin/compile to install the pinned ImageMagick and its policy"
(
  cd "$WORKDIR"
  bash "$ROOT/bin/compile" "$BUILD_DIR" "$CACHE_DIR"
) >"$WORKDIR/compile.log" 2>&1
compile_status=$?
if [ "$compile_status" -ne 0 ]; then
  echo "bin/compile failed (exit $compile_status)"
  tail -40 "$WORKDIR/compile.log"
  exit 1
fi

profile="$BUILD_DIR/.profile.d/imagemagick.sh"
if [ ! -f "$profile" ]; then
  echo "bin/compile did not write $profile"
  exit 1
fi
# shellcheck disable=SC1090
source "$profile"

if ! command -v convert >/dev/null 2>&1; then
  echo "convert is not on PATH after sourcing the buildpack profile"
  exit 1
fi

failures=0

# sep is the shell metacharacter inserted after the single quote that closes
# the https delegate argument. The delegate stores quotes as single quotes
# on Linux, and the filename sanitizer keeps that quote.
run_case() {
  local name="$1"
  local sep="$2"
  shift 2
  local marker="$MARKER_DIR/$name"
  rm -f "$marker"
  local payload
  payload="$(printf "https://127.0.0.1:1/noop'%s touch %s %s echo '" "$sep" "$marker" "$sep")"
  local arg args=()
  for arg in "$@"; do
    if [ "$arg" = "PAYLOAD" ]; then
      args+=("$payload")
    else
      args+=("$arg")
    fi
  done
  set +e
  "${args[@]}" >"$WORKDIR/$name.out" 2>&1
  set -e
  if [ -e "$marker" ]; then
    echo "FAIL $name: injected command created $marker"
    failures=$((failures + 1))
  else
    echo "ok   $name: injected command did not run"
  fi
}

# Same breakout, but the command prints a process environment variable.
# The file appearing is the failure, including when the read is refused
# only after the shell has already run.
run_env_case() {
  local name="$1"
  shift
  local marker="$MARKER_DIR/$name"
  rm -f "$marker"
  local payload
  payload="https://127.0.0.1:1/noop'; printf %s \"\$TEST_DYNO_CONFIG\" > ${marker}; echo '"
  local arg args=()
  for arg in "$@"; do
    if [ "$arg" = "PAYLOAD" ]; then
      args+=("$payload")
    else
      args+=("$arg")
    fi
  done
  set +e
  "${args[@]}" >"$WORKDIR/$name.out" 2>&1
  set -e
  if [ -e "$marker" ]; then
    echo "FAIL $name: injected command wrote the process environment"
    failures=$((failures + 1))
  else
    echo "ok   $name: process environment was not written"
  fi
}

out="$WORKDIR/out-image"
# PAYLOAD is where the attacker-controlled filename is substituted.
# composite needs a second image. identify, mogrify, and conjure take the
# filename alone. The other tools take an output path.
for sep_name in "semicolon:;" "pipe:|"; do
  sep_label="${sep_name%%:*}"
  sep="${sep_name#*:}"
  run_case "convert-${sep_label}" "$sep" convert PAYLOAD "$out"
  run_case "identify-${sep_label}" "$sep" identify PAYLOAD
  run_case "magick-${sep_label}" "$sep" magick PAYLOAD "$out"
  run_case "magick-convert-${sep_label}" "$sep" magick convert PAYLOAD "$out"
  run_case "magick-identify-${sep_label}" "$sep" magick identify PAYLOAD
  run_case "mogrify-${sep_label}" "$sep" mogrify PAYLOAD
  run_case "montage-${sep_label}" "$sep" montage PAYLOAD "$out"
  run_case "stream-${sep_label}" "$sep" stream PAYLOAD "$out"
  run_case "compare-${sep_label}" "$sep" compare PAYLOAD "$out"
  run_case "composite-${sep_label}" "$sep" composite PAYLOAD xc:none "$out"
  run_case "conjure-${sep_label}" "$sep" conjure PAYLOAD
done

run_env_case "identify-env" identify PAYLOAD
run_env_case "convert-env" convert PAYLOAD "$out"
run_env_case "magick-identify-env" magick identify PAYLOAD

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) executed a shell command from an https filename"
  exit 1
fi
echo "https filenames did not execute shell commands"
exit 0
