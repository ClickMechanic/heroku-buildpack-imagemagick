#!/usr/bin/env bash
# Security property: the ImageMagick installed by bin/compile must not retrieve
# an image path that is an http, ftp, or file URL. These checks fail while that
# retrieval still happens.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/im-url-coder.XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

if ! pkg-config --exists libxml-2.0 || ! pkg-config --exists zlib; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq libxml2-dev zlib1g-dev pkg-config
fi
if ! pkg-config --exists libxml-2.0; then
  echo "harness error: libxml2 development files are required to compile the URL coder" >&2
  exit 2
fi

version="$(sed -n 's/^IMAGE_MAGICK_VERSION="${IMAGE_MAGICK_VERSION:-\(.*\)}".*/\1/p' "$ROOT/bin/compile")"
if [ -z "$version" ]; then
  echo "harness error: IMAGE_MAGICK_VERSION not found in bin/compile" >&2
  exit 2
fi

tarball="$WORK/ImageMagick-$version.tar.xz"
downloaded="$WORK/downloaded.tgz"
script_url="https://www.imagemagick.org/download/releases/ImageMagick-$version.tar.xz"
if ! wget -q -O "$tarball" "$script_url"; then
  rm -f "$tarball"
  if ! wget -q -O "$downloaded" "https://github.com/ImageMagick/ImageMagick/archive/refs/tags/${version}.tar.gz"; then
    echo "harness error: could not download ImageMagick $version" >&2
    exit 2
  fi
  src="$WORK/src"
  mkdir -p "$src"
  tar -xzf "$downloaded" -C "$src"
  if [ ! -d "$src/ImageMagick-$version" ]; then
    echo "harness error: archive layout for ImageMagick $version was not ImageMagick-$version/" >&2
    exit 2
  fi
  tar -cJf "$tarball" -C "$src" "ImageMagick-$version"
fi
if ! tar -tf "$tarball" >/dev/null; then
  echo "harness error: ImageMagick tarball is unreadable" >&2
  exit 2
fi

BUILD_DIR="$WORK/build"
CACHE_DIR="$WORK/cache"
mkdir -p "$BUILD_DIR" "$CACHE_DIR"
shim="$WORK/bin"
mkdir -p "$shim"
cat > "$shim/wget" <<EOF
#!/bin/sh
outdir="."
prev=""
for arg in "\$@"; do
  if [ "\$prev" = "-P" ]; then
    outdir="\$arg"
  fi
  prev="\$arg"
done
mkdir -p "\$outdir"
cp "$tarball" "\$outdir/ImageMagick-$version.tar.xz"
exit 0
EOF
chmod +x "$shim/wget"

# The profile script records compile-time HOME as the runtime install path.
# Heroku's slug root is that home, so compile with HOME set to the build dir.
if ! (cd "$BUILD_DIR" && HOME="$BUILD_DIR" PATH="$shim:$PATH" MAKEFLAGS="-j$(nproc)" bash "$ROOT/bin/compile" "$BUILD_DIR" "$CACHE_DIR") >"$WORK/compile.log" 2>&1; then
  tail -50 "$WORK/compile.log" >&2
  echo "harness error: bin/compile failed" >&2
  exit 2
fi

# shellcheck disable=SC1091
if ! (set +u; HOME="$BUILD_DIR" source "$BUILD_DIR/.profile.d/imagemagick.sh" && command -v magick >/dev/null); then
  echo "harness error: profile did not put magick on PATH" >&2
  exit 2
fi

export BUILD_DIR
python3 - <<'PY'
import os, re, socket, socketserver, subprocess, threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import ctypes

build = Path(os.environ["BUILD_DIR"])
env = os.environ.copy()
env["HOME"] = str(build)

def expand_profile_value(value, current):
    def repl(match):
        name = match.group(1) or match.group(2)
        return current.get(name, "")
    return re.sub(r"\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, value)

# Apply the same runtime environment the dyno profile installs.
profile = (build / ".profile.d" / "imagemagick.sh").read_text()
for line in profile.splitlines():
    line = line.strip()
    if not line.startswith("export "):
        continue
    key, value = line[len("export "):].split("=", 1)
    env[key] = expand_profile_value(value, env)

magick = env["PATH"].split(":")[0]
magick_bin = str(Path(magick) / "magick")
convert_bin = str(Path(magick) / "convert")
identify_bin = str(Path(magick) / "identify")
for binary in (magick_bin, convert_bin, identify_bin):
    if not os.path.exists(binary):
        raise SystemExit(f"harness error: missing {binary}")

work = build / "probe"
work.mkdir(exist_ok=True)
pixel = work / "pixel.png"
subprocess.run([magick_bin, "-size", "8x8", "xc:red", str(pixel)], check=True, env=env)
pixel_bytes = pixel.read_bytes()
secret = work / "secret.png"
secret.write_bytes(pixel_bytes)

libc = ctypes.CDLL("libc.so.6", use_errno=True)
IN_CREATE = 0x00000100
IN_OPEN = 0x00000020

def inotify_fd():
    fd = libc.inotify_init1(0)
    if fd < 0:
        raise SystemExit("harness error: inotify_init1 failed")
    return fd

def add_watch(fd, path, mask):
    wd = libc.inotify_add_watch(fd, os.fsencode(path), mask)
    if wd < 0:
        raise SystemExit(f"harness error: inotify_add_watch failed for {path}")
    return wd

def read_events(fd):
    os.set_blocking(fd, False)
    chunks = []
    try:
        while True:
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
    except BlockingIOError:
        pass
    return b"".join(chunks)

hits = []

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hits.append(self.path)
        body = pixel_bytes
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        return

httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
http_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

ftp_contacts = []

def serve_ftp():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    serve_ftp.port = srv.getsockname()[1]
    srv.settimeout(0.2)
    while not serve_ftp.stop:
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            continue
        ftp_contacts.append(addr)
        try:
            conn.settimeout(2)
            conn.sendall(b"220 ready\r\n")
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                line = data.decode("latin1", "replace").strip().upper()
                if line.startswith("USER"):
                    conn.sendall(b"331 ok\r\n")
                elif line.startswith("PASS"):
                    conn.sendall(b"230 ok\r\n")
                elif line.startswith("QUIT"):
                    conn.sendall(b"221 bye\r\n")
                    break
                else:
                    # Refuse the data connection. The control connection is the request.
                    conn.sendall(b"502 no\r\n")
        except Exception:
            pass
        finally:
            conn.close()
    srv.close()

serve_ftp.stop = False
ftp_thread = threading.Thread(target=serve_ftp, daemon=True)
ftp_thread.start()
while not hasattr(serve_ftp, "port"):
    pass
ftp_port = serve_ftp.port

failures = []

def run(name, args, watch_file=None):
    tmp = work / f"tmp-{name}"
    tmp.mkdir(exist_ok=True)
    for child in tmp.iterdir():
        child.unlink()
    run_env = env.copy()
    run_env["MAGICK_TMPDIR"] = str(tmp)
    run_env["TMPDIR"] = str(tmp)
    tmp_fd = inotify_fd()
    add_watch(tmp_fd, tmp, IN_CREATE)
    file_fd = None
    if watch_file is not None:
        file_fd = inotify_fd()
        add_watch(file_fd, watch_file, IN_OPEN)
    before_http = len(hits)
    before_ftp = len(ftp_contacts)
    try:
        proc = subprocess.run(args, env=run_env, capture_output=True, timeout=20)
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        proc = exc
        timed_out = True
    tmp_events = read_events(tmp_fd)
    os.close(tmp_fd)
    file_events = b""
    if file_fd is not None:
        file_events = read_events(file_fd)
        os.close(file_fd)
    new_http = hits[before_http:]
    new_ftp = ftp_contacts[before_ftp:]
    problems = []
    if new_http:
        problems.append(f"http request {new_http}")
    if new_ftp:
        problems.append(f"ftp connection {new_ftp}")
    if tmp_events:
        problems.append("temporary file created")
    if file_events:
        problems.append("target file opened")
    if problems:
        failures.append(f"{name}: " + ", ".join(problems))
        print(f"FAIL {name}: {', '.join(problems)}")
    else:
        print(f"PASS {name}")
    if timed_out and not problems:
        failures.append(f"{name}: timed out without a retrieval")
        print(f"FAIL {name}: timed out")

http_url = f"http://127.0.0.1:{http_port}/pixel.png"
http_upper = f"HTTP://127.0.0.1:{http_port}/pixel.png"
ftp_url = f"ftp://127.0.0.1:{ftp_port}/pixel.png"
file_url = f"file://{secret}"

bindir = Path(magick)
run("http_magick", [magick_bin, http_url, str(work / "http-magick.png")])
run("http_convert", [convert_bin, http_url, str(work / "http-convert.png")])
run("http_identify", [identify_bin, http_url])
run("http_uppercase", [magick_bin, http_upper, str(work / "http-upper.png")])
run("http_stream", [str(bindir / "stream"), http_url, "-"])
run("http_mogrify", [str(bindir / "mogrify"), "-resize", "4x4", http_url])
run("http_compare", [str(bindir / "compare"), "-metric", "AE", http_url, str(pixel), "null:"])
run("http_composite", [str(bindir / "composite"), http_url, str(pixel), str(work / "composite.png")])
run("http_montage", [str(bindir / "montage"), http_url, str(work / "montage.png")])
run("ftp_magick", [magick_bin, ftp_url, str(work / "ftp-magick.png")])
run("ftp_identify", [identify_bin, ftp_url])
run("file_magick", [magick_bin, file_url, str(work / "file-magick.png")], watch_file=secret)
run("file_identify", [identify_bin, file_url], watch_file=secret)

serve_ftp.stop = True
ftp_thread.join(timeout=2)
httpd.shutdown()

if failures:
    print(f"{len(failures)} retrievals were not refused")
    raise SystemExit(1)
print("image URLs were not retrieved")
PY
status=$?
exit "$status"
