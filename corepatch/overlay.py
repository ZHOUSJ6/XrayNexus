"""Produce a build overlay for the pinned, unmodified Xray checkout."""

import json
import os
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
core = Path.cwd()
output = Path(sys.argv[1]).resolve()
files = {}
meter = '"github.com/xtls/xray-core/common/nexusmeter"'


def add(name, code):
    target = output / name.replace("/", "_")
    target.write_text(code)
    subprocess.run(["gofmt", "-w", target], check=True)
    files[str(core / name)] = str(target)


def patch(name, *edits):
    code = (core / name).read_text()
    for before, after in edits:
        if code.count(before) != 1:
            raise SystemExit(f"Unexpected source in {name}: {before!r}")
        code = code.replace(before, after)
    add(name, code)


add("common/nexusmeter/meter.go", (here.parent / "internal/meter/meter.go").read_text())
add(
    "common/nexusmeter/policy.go",
    (here.parent / "internal/meter/policy.go").read_text(),
)
add("app/dispatcher/nexus.go", (here / "dispatcher.go.in").read_text())
splice = (here / "splice_linux.go.in").read_text()
if os.getenv("NEXUS_TEST_TRACE") == "1":
    marker = "unix.SPLICE_F_NONBLOCK)"
    assert splice.count(marker) == 2
    splice = splice.replace(marker, marker + '\n if n>0 { println("LAB_SPLICE_OK",n) }')
add("proxy/nexus_linux.go", splice)
patch(
    "main/run.go",
    ('"fmt"', '"fmt"\n' + meter),
    ("if err := server.Start();", "defer meter.Enable()()\n if err := server.Start();"),
)
patch(
    "app/dispatcher/default.go",
    (
        "handler.Dispatch(ctx, link)",
        """ctx, finish, allowed := observe(ctx,link,destination,ob)
       if !allowed {common.Interrupt(link.Reader);common.Interrupt(link.Writer);return}
       if finish!=nil {defer finish()}
       handler.Dispatch(ctx,link)""",
    ),
)
patch(
    "transport/pipe/reader.go",
    ("pipe *pipe", "pipe *pipe\n NexusRead func(buf.MultiBuffer)"),
    *[
        (
            f"return r.pipe.{call}",
            f"""mb,err:=r.pipe.{call}
         if r.NexusRead!=nil {{ r.NexusRead(mb) }}
         return mb,err""",
        )
        for call in ["ReadMultiBuffer()", "ReadMultiBufferTimeout(d)"]
    ],
)
patch(
    "common/mux/server.go",
    ('"context"', '"context"\n' + meter),
    ("go worker.run(ctx)", "go worker.run(meter.WithCarrier(ctx))"),
)
patch(
    "common/mux/client.go",
    (
        "go fetchInput(ctx, s, m.link.Writer)",
        """if _,pipeMode:=link.Reader.(*pipe.Reader);pipeMode {
           if w,ok:=link.Writer.(interface{NexusDetach()});ok {w.NexusDetach()}
       }
       go fetchInput(ctx, s, m.link.Writer)""",
    ),
)
patch(
    "proxy/proxy.go",
    (
        "statWriter, _ := writer.(*dispatcher.SizeStatWriter)",
        """rawWriter, progress := dispatcher.NexusSplice(writer)
       statWriter, _ := rawWriter.(*dispatcher.SizeStatWriter)""",
    ),
    (
        "w, err := tc.ReadFrom(readerConn)",
        """if progress!=nil {
         err:=nexusCopy(tc,readerConn,func(n int64){
           progress(n)
           if readCounter!=nil{readCounter.Add(n)}
           if writeCounter!=nil{writeCounter.Add(n)}
           if statWriter!=nil{statWriter.Counter.Add(n)}
         })
         if err!=nil && errors.Cause(err)!=io.EOF {return err}
         return nil
       }
       w, err := tc.ReadFrom(readerConn)""",
    ),
)
(output / "overlay.json").write_text(json.dumps({"Replace": files}))
