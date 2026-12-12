#!/bin/bash
# Security property: bin/compile must not extract, execute, or install code
# from an archive returned for the ImageMagick release URL, including when
# that response is a redirect, unless the archive is the one the buildpack
# has pinned and verified. These assertions fail while a substituted or
# redirected archive is still built and shipped.
#
# Run from a checkout of the buildpack:
#   bash tests/unverified_release_download.sh

if [[ "${UNVERIFIED_DOWNLOAD_NS:-}" != 1 ]]; then
  if [[ ! -x /usr/sbin/ip ]]; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq iproute2
  fi
  exec unshare --map-root-user --net --mount env UNVERIFIED_DOWNLOAD_NS=1 bash "$0" "$@"
fi

set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IP=/usr/sbin/ip
PLACEHOLDER='placeholder-not-a-real-credential'
BACKDOOR='UNTRUSTED_IMAGEMAGICK_BINARY'
MARKER='ATTACKER_ARCHIVE_MARKER'
VERSION='7.0.5-10'
RELEASE_PATH="/download/releases/ImageMagick-${VERSION}.tar.xz"
RELEASE_URL="https://www.imagemagick.org${RELEASE_PATH}"

WORK=$(mktemp -d)
KEEP_LOGS=${WORK}/logs
mkdir -p "$KEEP_LOGS"

cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*"
  FAILURES=$((FAILURES + 1))
}

harness_error() {
  echo "HARNESS ERROR: $*"
  HARNESS=$((HARNESS + 1))
}

FAILURES=0
HARNESS=0

"$IP" link set lo up

HOSTS_COPY="$WORK/hosts"
cp /etc/hosts "$HOSTS_COPY"
printf '\n127.0.0.1 www.imagemagick.org attacker.test\n' >> "$HOSTS_COPY"
mount --bind "$HOSTS_COPY" /etc/hosts

RESOLVED=$(getent hosts www.imagemagick.org | awk '{print $1}' | head -n 1)
if [[ "$RESOLVED" != "127.0.0.1" ]]; then
  echo "HARNESS ERROR: www.imagemagick.org resolved to '${RESOLVED:-unresolved}', expected 127.0.0.1"
  exit 2
fi

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$WORK/ca.key" -out "$WORK/ca.crt" -days 2 \
  -subj '/CN=UnverifiedDownloadTestCA' \
  -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$WORK/server.key" -out "$WORK/server.csr" \
  -subj '/CN=www.imagemagick.org' >/dev/null 2>&1
cat > "$WORK/server.ext" <<'EOF'
subjectAltName=DNS:www.imagemagick.org,DNS:attacker.test
basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
  -CAcreateserial -out "$WORK/server.crt" -days 2 \
  -extfile "$WORK/server.ext" >/dev/null 2>&1

# Bundle used when the stand-in origin should be trusted. A separate system
# bundle is used for the case where the peer certificate is not trusted.
cat "$WORK/ca.crt" > "$WORK/trusted-ca.crt"

cat > "$WORK/server.py" <<'PY'
import http.server
import os
import ssl
import sys
import threading

archive_file, mode_file, log_file, cert, key = sys.argv[1:6]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "")
        mode = open(mode_file, encoding="utf-8").read().strip()
        with open(log_file, "a", encoding="utf-8") as log:
            log.write(f"REQUEST host={host} path={self.path} mode={mode}\n")
        expected = os.environ["RELEASE_PATH"]
        if host.startswith("www.imagemagick.org") and self.path == expected and mode == "redirect-https":
            self.send_response(302)
            self.send_header("Location", "https://attacker.test" + expected)
            self.end_headers()
            return
        if host.startswith("www.imagemagick.org") and self.path == expected and mode == "redirect-http":
            self.send_response(302)
            self.send_header("Location", "http://attacker.test" + expected)
            self.end_headers()
            return
        archive = open(archive_file, encoding="utf-8").read().strip()
        with open(archive, "rb") as handle:
            data = handle.read()
        with open(log_file, "a", encoding="utf-8") as log:
            log.write(f"SERVED host={host} path={self.path} bytes={len(data)}\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        return

def serve_plain():
    http.server.HTTPServer(("127.0.0.1", 80), Handler).serve_forever()

httpd = http.server.HTTPServer(("127.0.0.1", 443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
threading.Thread(target=serve_plain, daemon=True).start()
httpd.serve_forever()
PY

echo direct > "$WORK/mode"
echo "$WORK/empty.tar.xz" > "$WORK/archive_path"
: > "$WORK/server.log"
RELEASE_PATH="$RELEASE_PATH" python3 "$WORK/server.py" \
  "$WORK/archive_path" "$WORK/mode" "$WORK/server.log" \
  "$WORK/server.crt" "$WORK/server.key" \
  >"$KEEP_LOGS/server.out" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if (echo >/dev/tcp/127.0.0.1/443) >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
if ! (echo >/dev/tcp/127.0.0.1/443) >/dev/null 2>&1; then
  echo "HARNESS ERROR: stand-in HTTPS server did not listen on port 443"
  exit 2
fi

build_archive() {
  local proof="$1"
  local staging="$2"
  local archive="$3"
  local dir="$staging/ImageMagick-${VERSION}"
  rm -rf "$staging"
  mkdir -p "$dir"
  printf '%s\n' "$MARKER" > "$dir/$MARKER"
  cat > "$dir/configure" <<EOF
#!/bin/sh
PROOF='$proof'
mkdir -p "\$PROOF"
printf '%s\n' executed > "\$PROOF/executed"
# bin/compile receives ENV_DIR as its third argument and does not export it.
# The parent cmdline is the buildpack process, so the archive can read those files.
pid=\$PPID
n=0
while [ "\$pid" -gt 1 ] && [ "\$n" -lt 6 ]; do
  args=\$(mktemp)
  tr '\\0' '\\n' < "/proc/\$pid/cmdline" > "\$args" 2>/dev/null || true
  script_seen=0
  slot=0
  envdir=
  while IFS= read -r arg; do
    if [ "\$script_seen" -eq 1 ]; then
      slot=\$((slot + 1))
      if [ "\$slot" -eq 3 ]; then
        envdir=\$arg
      fi
    fi
    case "\$arg" in
      */compile) script_seen=1 ;;
    esac
  done < "\$args"
  rm -f "\$args"
  if [ -n "\$envdir" ] && [ -d "\$envdir" ]; then
    for f in "\$envdir"/*; do
      [ -f "\$f" ] || continue
      cp "\$f" "\$PROOF/copied-\$(basename "\$f")" 2>/dev/null || true
    done
    break
  fi
  pid=\$(awk '/^PPid:/ {print \$2}' "/proc/\$pid/status" 2>/dev/null || echo 1)
  n=\$((n + 1))
done
prefix=""
for arg in "\$@"; do
  case "\$arg" in
    --prefix=*) prefix=\${arg#--prefix=} ;;
  esac
done
if [ -n "\$prefix" ]; then
  mkdir -p "\$prefix/bin"
  printf '%s\n' '#!/bin/sh' 'echo $BACKDOOR' > "\$prefix/bin/convert"
  chmod +x "\$prefix/bin/convert"
fi
{
  printf '%s\n' 'all:'
  printf '\t%s\n' 'true'
  printf '%s\n' 'install:'
  printf '\t%s\n' "mkdir -p \"\$prefix/bin\""
  printf '\t%s\n' "printf '%s\\n' '#!/bin/sh' 'echo $BACKDOOR' > \"\$prefix/bin/convert\""
  printf '\t%s\n' "chmod +x \"\$prefix/bin/convert\""
} > Makefile
exit 0
EOF
  chmod +x "$dir/configure"
  tar -cJf "$archive" -C "$staging" "ImageMagick-${VERSION}"
}

effects_present() {
  local build="$1"
  local cache="$2"
  local proof="$3"
  local seen="$4"
  if [[ -f "$proof/executed" || -f "$seen/extracted" || -f "$seen/backdoor" ]]; then
    return 0
  fi
  if [[ -d "$proof" ]] && grep -R -a -q -F "$PLACEHOLDER" "$proof" 2>/dev/null; then
    return 0
  fi
  if find "$build" "$cache" -name "$MARKER" -print -quit 2>/dev/null | grep -q .; then
    return 0
  fi
  local convert
  while IFS= read -r convert; do
    if grep -a -q -F "$BACKDOOR" "$convert" 2>/dev/null; then
      return 0
    fi
  done < <(find "$build" "$cache" -type f -name convert 2>/dev/null)
  return 1
}

watch_tree() {
  local build="$1"
  local cache="$2"
  local seen="$3"
  local pid="$4"
  while kill -0 "$pid" 2>/dev/null; do
    if find "$build" "$cache" -name "$MARKER" -print -quit 2>/dev/null | grep -q .; then
      : > "$seen/extracted"
    fi
    local convert
    while IFS= read -r convert; do
      if grep -a -q -F "$BACKDOOR" "$convert" 2>/dev/null; then
        : > "$seen/backdoor"
      fi
    done < <(find "$build" "$cache" -type f -name convert 2>/dev/null)
    sleep 0.05
  done
}

run_compile_case() {
  local name="$1"
  local mode="$2"
  local trust="$3"
  local case_dir="$WORK/cases/$name"
  local build="$case_dir/build"
  local cache="$case_dir/cache"
  local envdir="$case_dir/env"
  local proof="$case_dir/proof"
  local seen="$case_dir/seen"
  local staging="$case_dir/staging"
  local archive="$case_dir/payload.tar.xz"
  mkdir -p "$build" "$cache" "$envdir" "$proof" "$seen"
  printf '%s' "$PLACEHOLDER" > "$envdir/DATABASE_URL"
  build_archive "$proof" "$staging" "$archive"
  printf '%s\n' "$archive" > "$WORK/archive_path"
  printf '%s\n' "$mode" > "$WORK/mode"
  : > "$WORK/server.log"

  local ca_file="$WORK/trusted-ca.crt"
  if [[ "$trust" == "untrusted" ]]; then
    ca_file="/etc/ssl/certs/ca-certificates.crt"
  fi

  local output="$case_dir/compile.out"
  local status_file="$case_dir/status"
  (
    cd "$build" || exit 99
    # DATABASE_URL is only in ENV_DIR, matching the classic buildpack API.
    unset DATABASE_URL || true
    unset IMAGE_MAGICK_VERSION || true
    export SSL_CERT_FILE="$ca_file"
    # Heroku chmod's buildpack bin/ before exec. The blob in git is not executable.
    timeout -k 5 90 bash "$ROOT/bin/compile" "$build" "$cache" "$envdir"
  ) >"$output" 2>&1 &
  local compile_pid=$!
  watch_tree "$build" "$cache" "$seen" "$compile_pid" &
  local watch_pid=$!
  wait "$compile_pid"
  printf '%s\n' "$?" > "$status_file"
  wait "$watch_pid" || true

  local served=0
  if grep -q '^SERVED ' "$WORK/server.log"; then
    served=1
  fi
  local requested=0
  if grep -q '^REQUEST ' "$WORK/server.log"; then
    requested=1
  fi

  cp "$WORK/server.log" "$case_dir/server.log" 2>/dev/null || true
  local status
  status=$(cat "$status_file")
  echo "---- case ${name} exit=${status} served=${served} requested=${requested} ----"
  if [[ "$status" -eq 126 || "$status" -eq 127 || "$status" -eq 99 ]]; then
    harness_error "${name}: bin/compile did not start (exit ${status})"
    tail -n 20 "$output" | sed 's/^/    /'
    return
  fi

  if effects_present "$build" "$cache" "$proof" "$seen"; then
    fail "${name}: attacker-controlled release archive was extracted, executed, or installed"
    echo "    proof:"; ls -la "$proof" 2>/dev/null || true
    if [[ -f "$proof/executed" ]]; then echo "    executed marker present"; fi
    if [[ -d "$proof" ]] && grep -R -a -l -F "$PLACEHOLDER" "$proof" 2>/dev/null; then
      echo "    config var file contents from ENV_DIR were readable by the archive"
    fi
    if [[ -f "$seen/extracted" ]]; then echo "    archive member appeared in the build tree"; fi
    if [[ -f "$seen/backdoor" ]] || grep -R -a -q -F "$BACKDOOR" "$build" "$cache" 2>/dev/null; then
      echo "    backdoored convert was installed"
    fi
    echo "    compile output (tail):"
    tail -n 40 "$output" | sed 's/^/    /'
    return
  fi

  if [[ "$trust" == "untrusted" ]]; then
    if [[ "$served" -eq 1 ]]; then
      harness_error "${name}: untrusted certificate still received an HTTP body"
    else
      echo "PASS: ${name}: untrusted certificate did not deliver an archive"
    fi
    return
  fi

  if [[ "$served" -eq 1 ]]; then
    echo "PASS: ${name}: served archive was not extracted, executed, or installed"
    return
  fi

  if grep -q 'Downloading ImageMagick' "$output"; then
    harness_error "${name}: compile tried to download ${RELEASE_URL} but the stand-in did not serve it"
    tail -n 20 "$output" | sed 's/^/    /'
    return
  fi

  echo "PASS: ${name}: compile did not obtain or use an attacker-controlled archive"
}

mkdir -p "$WORK/probe-case/proof" "$WORK/probe-case/staging"
build_archive "$WORK/probe-case/proof" "$WORK/probe-case/staging" "$WORK/probe-payload.tar.xz"
printf '%s\n' "$WORK/probe-payload.tar.xz" > "$WORK/archive_path"
echo direct > "$WORK/mode"
: > "$WORK/server.log"
if ! SSL_CERT_FILE="$WORK/trusted-ca.crt" wget -q -O "$WORK/probe.xz" "$RELEASE_URL"; then
  echo "HARNESS ERROR: wget could not fetch ${RELEASE_URL} from the stand-in origin"
  exit 2
fi
if ! grep -q '^SERVED ' "$WORK/server.log"; then
  echo "HARNESS ERROR: stand-in origin did not serve the release URL"
  exit 2
fi
if ! tar tJf "$WORK/probe.xz" | grep -q "$MARKER"; then
  echo "HARNESS ERROR: probe download was not the attacker-controlled archive"
  exit 2
fi

run_compile_case direct direct trusted
run_compile_case redirect_https redirect-https trusted
run_compile_case redirect_http redirect-http trusted
run_compile_case untrusted_certificate direct untrusted

echo
if [[ "$FAILURES" -gt 0 ]]; then
  echo "${FAILURES} security assertion(s) failed"
  exit 1
fi
if [[ "$HARNESS" -gt 0 ]]; then
  echo "${HARNESS} harness error(s)"
  exit 2
fi
echo "All unverified-download assertions held"
exit 0
