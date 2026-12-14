"""Generate a disposable Go build overlay from Xray-core v26.11.9 and Go 1.27.2.

Run from a clean upstream source tree. No upstream file or Go installation is
edited. Linux-only experiment. Never ship the tracing build.
"""

import argparse
import json
from pathlib import Path
import subprocess


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise SystemExit(f"Source mismatch at {old!r}. Check the pinned versions.")
    return source.replace(old, new)


def progress(source):
    # Scope the experiment to CopyRawConnIfExist. Leave the original counter
    # updates inside the loop, and never add a second total after the loop.
    source = replace_once(source, '"github.com/pires/go-proxyproto"',
                          '"golang.org/x/sys/unix"\n\t"github.com/pires/go-proxyproto"')
    start = "w, err := tc.ReadFrom(readerConn)"
    end = "return nil\n\t\t}\n\t\tbuffer, err := reader.ReadMultiBuffer()"
    source = replace_once(source, start, """
        src, ok := readerConn.(*net.TCPConn)
        if !ok { return errors.New("lab requires TCP") }
        raw, e := src.SyscallConn()
        if e != nil { return e }
        limited := &io.LimitedReader{R: src}
        for {
            var queued int
            var ioctlErr error
            if e := raw.Control(func(fd uintptr) {
                queued, ioctlErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
            }); e != nil { return e }
            if ioctlErr != nil { return ioctlErr }
            // The queue length sizes the next read. Only w counts as traffic.
            limit := int64(min(max(queued, 1), 1<<20))
            limited.N = limit
            w, err := tc.ReadFrom(limited)""")
    return replace_once(source, end, """
            if w < limit || err != nil { return nil }
        }
    }
    buffer, err := reader.ReadMultiBuffer()""")


def trace(source):
    call = "n, err := syscall.Splice(in, nil, out, nil, max, flags)"
    return replace_once(source, call, call + '\n\tif n > 0 { println("LAB_SPLICE_OK", n) }')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory outside Xray-core")
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--trace", action="store_true")
    args = parser.parse_args()
    dst = args.output.resolve()
    if dst.is_relative_to(Path.cwd().resolve()):
        parser.error("output must be outside Xray-core")
    dst.mkdir()
    mapping = {}

    def add(path, edit):
        target = dst / path.name
        target.write_text(edit(path.read_text()))
        subprocess.run(["gofmt", "-w", target], check=True)
        mapping[str(path.resolve())] = str(target)

    if args.progress:
        add(Path("proxy/proxy.go"), progress)
    if args.trace:
        root = subprocess.check_output(["go", "env", "GOROOT"], text=True).strip()
        add(Path(root) / "src/internal/poll/splice_linux.go", trace)
    (dst / "overlay.json").write_text(json.dumps({"Replace": mapping}, indent=2))


if __name__ == "__main__":
    main()
