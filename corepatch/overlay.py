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
    ('"fmt"', '"fmt"\n' + meter + '\n\tinbound "github.com/xtls/xray-core/features/inbound"'),
    ("if err := server.Start();", "defer meter.Enable()()\n if err := server.Start();"),
    (
        """\t{
\t\tosSignals := make(chan os.Signal, 1)
\t\tsignal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
\t\t<-osSignals
\t}""",
        """\t{
\t\tosSignals := make(chan os.Signal, 2)
\t\tsignal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGUSR2)
\t\tsig := <-osSignals
\t\tif sig == syscall.SIGUSR2 {
\t\t\tif inst, ok := server.(*core.Instance); ok {
\t\t\t\tif mgr, ok := inst.GetFeature(inbound.ManagerType()).(interface{ Drain() error }); ok {
\t\t\t\t\t_ = mgr.Drain()
\t\t\t\t}
\t\t\t}
\t\t\tif reg := meter.Current(); reg != nil {
\t\t\t\t// Allow handshakes accepted just before Drain() to reach dispatcher.
\t\t\t\tgrace := time.NewTimer(500 * time.Millisecond)
\t\t\t\tfor {
\t\t\t\t\tselect {
\t\t\t\t\tcase <-grace.C:
\t\t\t\t\t\tgoto checkActive
\t\t\t\t\tcase s := <-osSignals:
\t\t\t\t\t\tif s != syscall.SIGUSR2 {
\t\t\t\t\t\t\tgrace.Stop()
\t\t\t\t\t\t\treturn
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t}
\t\t\tcheckActive:
\t\t\t\tif reg.ActiveCount() > 0 {
\t\t\t\t\tticker := time.NewTicker(250 * time.Millisecond)
\t\t\t\t\tdefer ticker.Stop()
\t\t\t\t\tfor reg.ActiveCount() > 0 {
\t\t\t\t\t\tselect {
\t\t\t\t\t\tcase <-ticker.C:
\t\t\t\t\t\tcase s := <-osSignals:
\t\t\t\t\t\t\tif s != syscall.SIGUSR2 {
\t\t\t\t\t\t\t\treturn
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t}
\t\t\t}
\t\t}
\t}""",
    ),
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
# Graceful drain: SIGUSR2 stops only the listeners so a handover core can take
# over the shared ports while the drained core finishes its live flows.
patch(
    "transport/internet/grpc/hub.go",
    (
        """func (l Listener) Close() error {
	l.s.Stop()
	return nil
}""",
        """func (l Listener) Drain() error {
	go l.s.GracefulStop()
	return nil
}

func (l Listener) Close() error {
	l.s.Stop()
	return nil
}""",
    ),
)
patch(
    "app/proxyman/inbound/worker.go",
    (
        """type worker interface {
	Start() error
	Close() error
	Port() net.Port
	Proxy() proxy.Inbound
}""",
        """type worker interface {
	Start() error
	Close() error
	Drain() error
	Port() net.Port
	Proxy() proxy.Inbound
}""",
    ),
    (
        "func (w *tcpWorker) Close() error {",
        """func (w *tcpWorker) Drain() error {
	if w.hub == nil {
		return nil
	}
	if d, ok := w.hub.(interface{ Drain() error }); ok {
		return d.Drain()
	}
	return common.Close(w.hub)
}

func (w *tcpWorker) Close() error {""",
    ),
    (
        "func (w *udpWorker) Close() error {",
        """func (w *udpWorker) Drain() error {
	w.Lock()
	defer w.Unlock()
	if w.hub != nil {
		return w.hub.Close()
	}
	return nil
}

func (w *udpWorker) Close() error {""",
    ),
    (
        "func (w *dsWorker) Close() error {",
        """func (w *dsWorker) Drain() error {
	if w.hub == nil {
		return nil
	}
	if d, ok := w.hub.(interface{ Drain() error }); ok {
		return d.Drain()
	}
	return common.Close(w.hub)
}

func (w *dsWorker) Close() error {""",
    ),
)
patch(
    "app/proxyman/inbound/always.go",
    (
        "func (h *AlwaysOnInboundHandler) Close() error {",
        """func (h *AlwaysOnInboundHandler) Drain() error {
	var errs []error
	for _, worker := range h.workers {
		errs = append(errs, worker.Drain())
	}
	if err := errors.Combine(errs...); err != nil {
		return errors.New("failed to drain all resources").Base(err)
	}
	return nil
}

func (h *AlwaysOnInboundHandler) Close() error {""",
    ),
)
patch(
    "app/proxyman/inbound/inbound.go",
    (
        "func (m *Manager) Close() error {",
        """func (m *Manager) Drain() error {
	m.access.Lock()
	defer m.access.Unlock()

	var errs []interface{}
	for _, handler := range m.taggedHandlers {
		var err error
		if d, ok := handler.(interface{ Drain() error }); ok {
			err = d.Drain()
		} else {
			err = handler.Close()
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, handler := range m.untaggedHandlers {
		var err error
		if d, ok := handler.(interface{ Drain() error }); ok {
			err = d.Drain()
		} else {
			err = handler.Close()
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return errors.New("failed to drain all handlers").Base(errors.New(serial.Concat(errs...)))
	}
	return nil
}

func (m *Manager) Close() error {""",
    ),
)
(output / "overlay.json").write_text(json.dumps({"Replace": files}))
