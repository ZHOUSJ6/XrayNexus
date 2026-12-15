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
    # Backport upstream 0f127f93 (Go 1.27.3+ crypto/tls.Conn.rawInput is *bytes.Buffer)
    # and e5e85ca9 (suppress outer TLS/REALITY CloseNotify after Vision direct copy).
    ("rawInput     *bytes.Buffer", "rawInput     **bytes.Buffer"),
    (
        "func NewVisionReader(reader buf.Reader, trafficState *TrafficState, isUplink bool, ctx context.Context, conn net.Conn, input *bytes.Reader, rawInput *bytes.Buffer, ob *session.Outbound) *VisionReader {",
        "func NewVisionReader(reader buf.Reader, trafficState *TrafficState, isUplink bool, ctx context.Context, conn net.Conn, input *bytes.Reader, rawInput **bytes.Buffer, ob *session.Outbound) *VisionReader {",
    ),
    (
        """\t\tif rawInputBuffer, err := buf.ReadFrom(w.rawInput); err == nil && !rawInputBuffer.IsEmpty() {
\t\t\tbuffer, _ = buf.MergeMulti(buffer, rawInputBuffer)
\t\t}
\t\t*w.input = bytes.Reader{} // release memory
\t\tw.input = nil
\t\t*w.rawInput = bytes.Buffer{} // release memory
\t\tw.rawInput = nil""",
        """\t\t*w.input = bytes.Reader{} // release memory
\t\tw.input = nil

\t\tif raw := *w.rawInput; raw != nil {
\t\t\tif rawInputBuffer, err := buf.ReadFrom(raw); err == nil && !rawInputBuffer.IsEmpty() {
\t\t\t\tbuffer, _ = buf.MergeMulti(buffer, rawInputBuffer)
\t\t\t}
\t\t}
\t\tw.rawInput = nil""",
    ),
    (
        "readerConn, readCounter, _ := UnwrapRawConn(w.conn)",
        "SuppressOuterCloseNotify(w.conn)\n\t\treaderConn, readCounter, _ := UnwrapRawConn(w.conn)",
    ),
    (
        "rawConn, _, writerCounter := UnwrapRawConn(w.conn)",
        "SuppressOuterCloseNotify(w.conn)\n\t\trawConn, _, writerCounter := UnwrapRawConn(w.conn)",
    ),
    (
        "func UnwrapRawConn(conn net.Conn) (net.Conn, stats.Counter, stats.Counter) {",
        """type CloseNotifySuppressor interface {
\tSuppressCloseNotify()
}

func SuppressOuterCloseNotify(conn net.Conn) {
\tif suppressor, ok := stat.TryUnwrapStatsConn(conn).(CloseNotifySuppressor); ok {
\t\tsuppressor.SuppressCloseNotify()
\t}
}

func UnwrapRawConn(conn net.Conn) (net.Conn, stats.Counter, stats.Counter) {""",
    ),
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
patch(
    "proxy/vless/vless.go",
    (
        'const (\n\tNone = "none"\n\tXRV  = "xtls-rprx-vision"\n)',
        """import (
\t"bytes"
\t"net"
\t"reflect"

\t"github.com/xtls/xray-core/common/utils"
)

const (
\tNone = "none"
\tXRV  = "xtls-rprx-vision"
)

func AccessTLSBuffers(conn net.Conn) (*bytes.Reader, **bytes.Buffer) {
\tinput := utils.AccessField[bytes.Reader](conn, "input")
\tfield := reflect.ValueOf(conn).Elem().FieldByName("rawInput")
\tif field.Kind() == reflect.Pointer {
\t\treturn input, utils.AccessField[*bytes.Buffer](conn, "rawInput")
\t}
\traw := utils.AccessField[bytes.Buffer](conn, "rawInput")
\treturn input, &raw
}""",
    ),
)
patch(
    "proxy/vless/inbound/inbound.go",
    ('\t"reflect"\n', ""),
    ('\t"unsafe"\n', ""),
    ("var rawInput *bytes.Buffer", "var rawInput **bytes.Buffer"),
    (
        """\t\t\t\tvar t reflect.Type
\t\t\t\tvar p uintptr
\t\t\t\tif commonConn, ok := connection.(*encryption.CommonConn); ok {
\t\t\t\t\tif _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
\t\t\t\t\t\tinbound.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
\t\t\t\t\t}
\t\t\t\t\tt = reflect.TypeOf(commonConn).Elem()
\t\t\t\t\tp = uintptr(unsafe.Pointer(commonConn))
\t\t\t\t} else if tlsConn, ok := iConn.(*tls.Conn); ok {
\t\t\t\t\tif tlsConn.ConnectionState().Version != gotls.VersionTLS13 {
\t\t\t\t\t\treturn errors.New(`failed to use `+requestAddons.Flow+`, found outer tls version `, tlsConn.ConnectionState().Version).AtWarning()
\t\t\t\t\t}
\t\t\t\t\tt = reflect.TypeOf(tlsConn.Conn).Elem()
\t\t\t\t\tp = uintptr(unsafe.Pointer(tlsConn.Conn))
\t\t\t\t} else if realityConn, ok := iConn.(*reality.Conn); ok {
\t\t\t\t\tt = reflect.TypeOf(realityConn.Conn).Elem()
\t\t\t\t\tp = uintptr(unsafe.Pointer(realityConn.Conn))
\t\t\t\t} else {
\t\t\t\t\treturn errors.New("XTLS only supports TLS and REALITY directly for now.").AtWarning()
\t\t\t\t}
\t\t\t\ti, _ := t.FieldByName("input")
\t\t\t\tr, _ := t.FieldByName("rawInput")
\t\t\t\tinput = (*bytes.Reader)(unsafe.Pointer(p + i.Offset))
\t\t\t\trawInput = (*bytes.Buffer)(unsafe.Pointer(p + r.Offset))""",
        """\t\t\t\tvar target net.Conn
\t\t\t\tif commonConn, ok := connection.(*encryption.CommonConn); ok {
\t\t\t\t\tif _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
\t\t\t\t\t\tinbound.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
\t\t\t\t\t}
\t\t\t\t\ttarget = commonConn
\t\t\t\t} else if tlsConn, ok := iConn.(*tls.Conn); ok {
\t\t\t\t\tif tlsConn.ConnectionState().Version != gotls.VersionTLS13 {
\t\t\t\t\t\treturn errors.New(`failed to use `+requestAddons.Flow+`, found outer tls version `, tlsConn.ConnectionState().Version).AtWarning()
\t\t\t\t\t}
\t\t\t\t\ttarget = tlsConn.Conn
\t\t\t\t} else if realityConn, ok := iConn.(*reality.Conn); ok {
\t\t\t\t\ttarget = realityConn.Conn
\t\t\t\t} else {
\t\t\t\t\treturn errors.New("XTLS only supports TLS and REALITY directly for now.").AtWarning()
\t\t\t\t}
\t\t\t\tinput, rawInput = vless.AccessTLSBuffers(target)""",
    ),
)
patch(
    "proxy/vless/outbound/outbound.go",
    ('\t"reflect"\n', ""),
    ('\t"unsafe"\n', ""),
    ("var rawInput *bytes.Buffer", "var rawInput **bytes.Buffer"),
    (
        """\t\t\tvar t reflect.Type
\t\t\tvar p uintptr
\t\t\tif commonConn, ok := conn.(*encryption.CommonConn); ok {
\t\t\t\tif _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
\t\t\t\t\tob.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
\t\t\t\t}
\t\t\t\tt = reflect.TypeOf(commonConn).Elem()
\t\t\t\tp = uintptr(unsafe.Pointer(commonConn))
\t\t\t} else if tlsConn, ok := iConn.(*tls.Conn); ok {
\t\t\t\tt = reflect.TypeOf(tlsConn.Conn).Elem()
\t\t\t\tp = uintptr(unsafe.Pointer(tlsConn.Conn))
\t\t\t} else if utlsConn, ok := iConn.(*tls.UConn); ok {
\t\t\t\tt = reflect.TypeOf(utlsConn.Conn).Elem()
\t\t\t\tp = uintptr(unsafe.Pointer(utlsConn.Conn))
\t\t\t} else if realityConn, ok := iConn.(*reality.UConn); ok {
\t\t\t\tt = reflect.TypeOf(realityConn.Conn).Elem()
\t\t\t\tp = uintptr(unsafe.Pointer(realityConn.Conn))
\t\t\t} else {
\t\t\t\treturn errors.New("XTLS only supports TLS and REALITY directly for now.").AtWarning()
\t\t\t}
\t\t\ti, _ := t.FieldByName("input")
\t\t\tr, _ := t.FieldByName("rawInput")
\t\t\tinput = (*bytes.Reader)(unsafe.Pointer(p + i.Offset))
\t\t\trawInput = (*bytes.Buffer)(unsafe.Pointer(p + r.Offset))""",
        """\t\t\tvar target net.Conn
\t\t\tif commonConn, ok := conn.(*encryption.CommonConn); ok {
\t\t\t\tif _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
\t\t\t\t\tob.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
\t\t\t\t}
\t\t\t\ttarget = commonConn
\t\t\t} else if tlsConn, ok := iConn.(*tls.Conn); ok {
\t\t\t\ttarget = tlsConn.Conn
\t\t\t} else if utlsConn, ok := iConn.(*tls.UConn); ok {
\t\t\t\ttarget = utlsConn.Conn
\t\t\t} else if realityConn, ok := iConn.(*reality.UConn); ok {
\t\t\t\ttarget = realityConn.Conn
\t\t\t} else {
\t\t\t\treturn errors.New("XTLS only supports TLS and REALITY directly for now.").AtWarning()
\t\t\t}
\t\t\tinput, rawInput = vless.AccessTLSBuffers(target)""",
    ),
)
patch(
    "transport/internet/reality/reality.go",
    ('\t"sync"\n', '\t"sync"\n\t"sync/atomic"\n'),
    (
        "type Conn struct {\n\t*reality.Conn\n}",
        """type Conn struct {
\t*reality.Conn
\tsuppressCloseNotify atomic.Bool
}

func (c *Conn) SuppressCloseNotify() {
\tc.suppressCloseNotify.Store(true)
}

func (c *Conn) Close() error {
\tif c.suppressCloseNotify.Load() {
\t\treturn c.Conn.NetConn().Close()
\t}
\treturn c.Conn.Close()
}""",
    ),
    (
        """type UConn struct {
\t*utls.UConn
\tConfig     *Config
\tServerName string
\tAuthKey    []byte
\tVerified   bool
}""",
        """type UConn struct {
\t*utls.UConn
\tConfig              *Config
\tServerName          string
\tAuthKey             []byte
\tVerified            bool
\tsuppressCloseNotify atomic.Bool
}

func (c *UConn) SuppressCloseNotify() {
\tc.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
\tif c.suppressCloseNotify.Load() {
\t\treturn c.NetConn().Close()
\t}
\treturn c.UConn.Close()
}""",
    ),
)
patch(
    "transport/internet/tls/tls.go",
    ('\t"slices"\n', '\t"slices"\n\t"sync/atomic"\n'),
    (
        "type Conn struct {\n\t*tls.Conn\n}",
        "type Conn struct {\n\t*tls.Conn\n\tsuppressCloseNotify atomic.Bool\n}",
    ),
    (
        "func (c *Conn) Close() error {\n",
        """func (c *Conn) SuppressCloseNotify() {
\tc.suppressCloseNotify.Store(true)
}

func (c *Conn) Close() error {
\tif c.suppressCloseNotify.Load() {
\t\treturn c.Conn.NetConn().Close()
\t}
""",
    ),
    (
        "type UConn struct {\n\t*utls.UConn\n}",
        "type UConn struct {\n\t*utls.UConn\n\tsuppressCloseNotify atomic.Bool\n}",
    ),
    (
        "func (c *UConn) Close() error {\n",
        """func (c *UConn) SuppressCloseNotify() {
\tc.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
\tif c.suppressCloseNotify.Load() {
\t\treturn c.Conn.NetConn().Close()
\t}
""",
    ),
)
patch(
    "common/buf/io.go",
    # Backport upstream a52db8f6 (#7327): returning (nil, nil) on timeout sends
    # an empty MultiBuffer to VMess chunk writers and prematurely signals EOF.
    (
        "\tcase <-timeout:\n\t\treturn nil, nil\n",
        "\tcase <-timeout:\n\t\treturn nil, ErrReadTimeout\n",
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
