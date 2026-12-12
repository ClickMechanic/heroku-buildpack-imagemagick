#!/usr/bin/env python3
"""Security property: converting a GIF must not return leftover heap bytes.

The buildpack pins an ImageMagick release and installs a policy that still
allows the GIF coder. This test builds that release, plants a known pattern
in every malloc block, and decodes a GIF whose global color-table flag is
clear, whose size bits are non-zero, and whose frame has no local palette.

A vulnerable reader copies the uninitialized global palette into the frame
colormap, so pixel indexes reproduce the planted pattern. The test fails
while that happens. It passes when the decoder clears that palette, rejects
the file, or the installed policy refuses GIF. A GIF that does supply a
global color table must still decode to those colors when GIF is allowed, so
a harness that never reaches the reader cannot pass.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIXELS = 32


def poison_byte(offset):
    return 0xA5 ^ ((offset * 17) & 0xFF)


def expected_heap_color(index):
    return tuple(poison_byte(3 * index + channel) for channel in range(3))


def pinned_version():
    text = open(os.path.join(ROOT, "bin", "compile"), encoding="utf-8").read()
    match = re.search(
        r'IMAGE_MAGICK_VERSION="\$\{IMAGE_MAGICK_VERSION:-([^}]+)\}"',
        text,
    )
    if not match:
        raise SystemExit("bin/compile does not pin IMAGE_MAGICK_VERSION")
    version = match.group(1)
    if not re.fullmatch(r"[0-9A-Za-z._-]+", version):
        raise SystemExit("refusing unusual ImageMagick version %r" % version)
    return version


def run(cmd, cwd=None, env=None):
    print("+", " ".join(cmd), flush=True)
    subprocess.check_call(cmd, cwd=cwd, env=env)


def build_imagemagick(version):
    cache = os.path.join("/tmp", "gif-palette-disclosure-build", version)
    convert = os.path.join(cache, "prefix", "bin", "convert")
    magick = os.path.join(cache, "prefix", "bin", "magick")
    if os.path.isfile(convert) and os.path.isfile(magick):
        return convert, magick
    os.makedirs(cache, exist_ok=True)
    tarball = os.path.join(cache, "ImageMagick-%s.tar.gz" % version)
    if not os.path.isfile(tarball):
        urls = [
            "https://www.imagemagick.org/download/releases/ImageMagick-%s.tar.xz"
            % version,
            "https://github.com/ImageMagick/ImageMagick/archive/refs/tags/%s.tar.gz"
            % version,
        ]
        last_error = None
        for url in urls:
            try:
                print("downloading", url, flush=True)
                urllib.request.urlretrieve(url, tarball)
                last_error = None
                break
            except Exception as exc:  # noqa: BLE001 - try the next source
                last_error = exc
                if os.path.exists(tarball):
                    os.remove(tarball)
        if last_error is not None:
            raise SystemExit("could not download ImageMagick %s: %s" % (version, last_error))
    src = os.path.join(cache, "src")
    if not os.path.isdir(src):
        os.makedirs(src)
        with tarfile.open(tarball) as archive:
            archive.extractall(src)
    roots = [os.path.join(src, name) for name in os.listdir(src)]
    roots = [path for path in roots if os.path.isdir(path)]
    if len(roots) != 1:
        raise SystemExit("expected one source directory in %s" % src)
    source = roots[0]
    prefix = os.path.join(cache, "prefix")
    if not os.path.isfile(os.path.join(source, "Makefile")):
        run(
            [
                "./configure",
                "--prefix=%s" % prefix,
                "--disable-shared",
                "--enable-static",
                "--disable-openmp",
                "--without-magick-plus-plus",
                "--without-perl",
                "--without-x",
                "--disable-docs",
                "--without-modules",
                "--with-quantum-depth=16",
            ],
            cwd=source,
        )
    run(["make", "-j%s" % (os.cpu_count() or 2)], cwd=source)
    run(["make", "install"], cwd=source)
    if not os.path.isfile(convert):
        raise SystemExit("build did not install convert")
    return convert, magick


def install_buildpack_config(dest):
    """Write the policy and magic files bin/compile installs."""
    os.makedirs(dest, exist_ok=True)
    lines = open(os.path.join(ROOT, "bin", "compile"), encoding="utf-8").read().splitlines()
    start = next(i for i, line in enumerate(lines) if "Writing policy file" in line)
    end = next(i for i, line in enumerate(lines) if "Updating environment variables" in line)
    snippet = "\n".join(lines[start:end]) + "\n"
    env = os.environ.copy()
    env["INSTALL_DIR"] = dest
    subprocess.run(["bash", "-s"], input=snippet, text=True, env=env, check=True)


def lzw_compress(indexes, min_code_size):
    clear = 1 << min_code_size
    eoi = clear + 1
    code_size = min_code_size + 1
    next_code = eoi + 1
    table = {bytes([i]): i for i in range(clear)}
    out = bytearray()
    bitbuf = 0
    bitcount = 0

    def write(code, size):
        nonlocal bitbuf, bitcount
        bitbuf |= code << bitcount
        bitcount += size
        while bitcount >= 8:
            out.append(bitbuf & 0xFF)
            bitbuf >>= 8
            bitcount -= 8

    write(clear, code_size)
    prefix = b""
    for value in indexes:
        chunk = bytes([value])
        candidate = prefix + chunk
        if candidate in table:
            prefix = candidate
            continue
        write(table[prefix], code_size)
        if next_code < 4096:
            table[candidate] = next_code
            next_code += 1
            if next_code == (1 << code_size) and code_size < 12:
                code_size += 1
        prefix = chunk
    if prefix:
        write(table[prefix], code_size)
    write(eoi, code_size)
    if bitcount:
        out.append(bitbuf & 0xFF)
    return bytes(out)


def gif_bytes(indexes, with_global_table):
    width = len(indexes)
    size_bits = 7
    packed = size_bits | (0x80 if with_global_table else 0)
    blob = bytearray(b"GIF89a")
    blob += width.to_bytes(2, "little")
    blob += (1).to_bytes(2, "little")
    blob += bytes([packed, 0, 0])
    if with_global_table:
        table = bytearray(256 * 3)
        for index in range(256):
            table[3 * index] = (index * 3) & 0xFF
            table[3 * index + 1] = 0x10
            table[3 * index + 2] = 0x20
        blob += table
    blob += b","
    blob += (0).to_bytes(2, "little")
    blob += (0).to_bytes(2, "little")
    blob += width.to_bytes(2, "little")
    blob += (1).to_bytes(2, "little")
    blob += bytes([0])  # no local palette, not interlaced
    compressed = lzw_compress(indexes, 8)
    blob += bytes([8])
    offset = 0
    while offset < len(compressed):
        block = compressed[offset : offset + 255]
        blob.append(len(block))
        blob += block
        offset += 255
    blob += b"\x00;"
    return bytes(blob)


def compile_poison(path):
    source = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>

static __thread int in_hook;

static void *(*real_malloc)(size_t);

static void resolve(void) {
  in_hook = 1;
  real_malloc = (void *(*)(size_t)) dlsym(RTLD_NEXT, "malloc");
  in_hook = 0;
}

static void fill(unsigned char *block, size_t size) {
  size_t i;
  for (i = 0; i < size; i++)
    block[i] = (unsigned char) (0xA5 ^ (unsigned char) ((i * 17u) & 0xffu));
}

void *malloc(size_t size) {
  void *block;
  if (real_malloc == NULL)
    resolve();
  if (in_hook)
    return real_malloc(size);
  in_hook = 1;
  block = real_malloc(size == 0 ? 1 : size);
  if (block != NULL && size != 0)
    fill((unsigned char *) block, size);
  in_hook = 0;
  return block;
}
"""
    c_path = path + ".c"
    with open(c_path, "w", encoding="utf-8") as handle:
        handle.write(source)
    run(["gcc", "-shared", "-fPIC", "-O2", "-o", path, c_path, "-ldl"])


def parse_pixels(stdout):
    """8-bit colors from ImageMagick txt: output.

    Named colors such as black omit the srgb() annotation, so the hex
    sample is the stable channel value.
    """
    found = []
    for match in re.finditer(r"#([0-9A-Fa-f]{6})\b", stdout):
        hex_color = match.group(1)
        found.append(tuple(int(hex_color[i : i + 2], 16) for i in (0, 2, 4)))
    return found


def leaked_indexes(pixels):
    leaked = []
    for index, color in enumerate(pixels):
        if color == expected_heap_color(index):
            leaked.append(index)
    return leaked


def decode(binary, args, env, workdir):
    proc = subprocess.run(
        [binary, *args, "txt:"],
        cwd=workdir,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main():
    version = pinned_version()
    print("pinned ImageMagick", version, flush=True)
    convert, magick = build_imagemagick(version)
    work = tempfile.mkdtemp(prefix="gif-palette-")
    try:
        config = os.path.join(work, "config")
        install_buildpack_config(config)
        compile_poison(os.path.join(work, "poison.so"))
        indexes = list(range(PIXELS))
        control_path = os.path.join(work, "control.gif")
        attack_path = os.path.join(work, "attack.gif")
        nameless_path = os.path.join(work, "upload.bin")
        with open(control_path, "wb") as handle:
            handle.write(gif_bytes(indexes, with_global_table=True))
        attack = gif_bytes(indexes, with_global_table=False)
        with open(attack_path, "wb") as handle:
            handle.write(attack)
        with open(nameless_path, "wb") as handle:
            handle.write(attack)
        env = os.environ.copy()
        env["MAGICK_CONFIGURE_PATH"] = config
        env["LD_PRELOAD"] = os.path.join(work, "poison.so")
        env.pop("MAGICK_CODER_MODULE_PATH", None)

        code, stdout, stderr = decode(convert, [control_path], env, work)
        denied = code != 0 and "NotAuthorized" in stderr
        if denied:
            print("GIF coder refused by installed policy")
        elif code != 0 or not parse_pixels(stdout):
            sys.stderr.write(stderr)
            raise SystemExit("control GIF did not decode (exit %s)" % code)
        else:
            pixels = parse_pixels(stdout)
            if pixels[0] != (0, 16, 32):
                raise SystemExit("control GIF palette was not preserved: %s" % (pixels[0],))
            if leaked_indexes(pixels):
                raise SystemExit("control GIF unexpectedly matched the heap pattern")
            print("control GIF decoded to its declared palette")

        cases = [
            ("convert extension", convert, [attack_path]),
            ("convert magic", convert, [nameless_path]),
            ("convert explicit coder", convert, ["gif:" + nameless_path]),
            ("magick extension", magick, [attack_path]),
        ]
        failures = []
        for name, binary, args in cases:
            code, stdout, stderr = decode(binary, args, env, work)
            pixels = parse_pixels(stdout)
            leaked = leaked_indexes(pixels)
            print(
                "%s exit=%s pixels=%s leaked=%s"
                % (name, code, len(pixels), leaked[:8]),
                flush=True,
            )
            if denied:
                if "NotAuthorized" not in stderr and leaked:
                    failures.append("%s leaked heap colors despite policy: %s" % (name, leaked))
                elif leaked:
                    failures.append("%s returned heap colors: %s" % (name, leaked))
                continue
            if leaked:
                failures.append(
                    "%s copied uninitialized palette bytes into pixels %s"
                    % (name, leaked)
                )
            elif code == 0 and len(pixels) != PIXELS:
                failures.append("%s decoded %s pixels, expected %s" % (name, len(pixels), PIXELS))
        if failures:
            for failure in failures:
                print("FAIL:", failure, file=sys.stderr)
            return 1
        print("PASS: converted GIF did not disclose the planted heap pattern")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
