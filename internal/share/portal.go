package share

import (
	"fmt"
	"html/template"
	"net/url"
	"strings"
	"time"
)

// PortalData carries display metadata and the bearer URL, never NodeEntry.
type PortalData struct {
	Title, Status, StatusKind           string
	Upload, Download, Quota             int64
	Expiry                              time.Time
	UpdateInterval                      int // hours
	SubURL                              string
	NodeNames                           []string
	Warnings                            []SkipWarning
	AllowClash, AllowSingbox, AllowXray bool
}

func dataSize(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	size := float64(n)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		size /= 1024
		if size < 1024 {
			return fmt.Sprintf("%.2f %s", size, unit)
		}
	}
	return ""
}

type portalView struct {
	PortalData
	Up, Down, Used, Total, Remaining, Expires       string
	Percent                                         float64
	QR                                              template.HTML
	Base64URL, LinksURL, ClashURL, SingURL, XrayURL string
	InstallClash, InstallSing                       template.URL
}

func (v *portalView) XrayNodeURL(name string) string {
	return v.XrayURL + "&node=" + url.QueryEscape(name)
}

func RenderPortalHTML(d PortalData) string {
	up, down, total := uint64(max(0, d.Upload)), uint64(max(0, d.Download)), uint64(max(0, d.Quota))
	used := up + down
	v := portalView{PortalData: d, Up: dataSize(up), Down: dataSize(down), Used: dataSize(used), Total: "不限", Remaining: "不限", Expires: "长期有效"}
	if total > 0 {
		v.Total = dataSize(total)
		v.Remaining = dataSize(total - min(used, total))
		v.Percent = min(100, 100*float64(used)/float64(total))
	}
	if !d.Expiry.IsZero() {
		v.Expires = d.Expiry.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	if v.UpdateInterval <= 0 {
		v.UpdateInterval = 24
	}
	if v.Title == "" {
		v.Title = "我的订阅"
	}
	if v.Status == "" {
		v.Status = "可用"
	}
	switch v.StatusKind {
	case "ok", "active", "success":
		v.StatusKind = "ok"
	case "warning", "warn":
		v.StatusKind = "warn"
	default:
		v.StatusKind = "off"
	}
	u, err := url.Parse(d.SubURL)
	if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil {
		target := func(name string) string {
			link := *u
			q := link.Query()
			q.Set("target", name)
			link.RawQuery = q.Encode()
			return link.String()
		}
		v.Base64URL, v.LinksURL = target("base64"), target("links")
		v.ClashURL, v.SingURL, v.XrayURL = target("clash"), target("singbox"), target("xray")
		// Only the fixed application schemes bypass html/template's scheme
		// whitelist. The full HTTPS/HTTP address is a single encoded parameter.
		v.InstallClash = template.URL("clash://install-config?url=" + url.QueryEscape(v.ClashURL))
		v.InstallSing = template.URL("sing-box://import-remote-profile?url=" + url.QueryEscape(v.SingURL))
		if svg, err := GenerateQRSVG(d.SubURL); err == nil {
			v.QR = template.HTML(svg)
		}
	} else {
		v.SubURL = ""
	}
	var b strings.Builder
	if err := portal.Execute(&b, &v); err != nil {
		return ""
	}
	return b.String()
}

var portal = template.Must(template.New("subscription").Parse(`<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light dark;--bg:#f2f5f5;--paper:#fff;--ink:#122727;--dim:#586969;--line:#dce5e4;--accent:#006e65;--tint:#dcf5ee;--warn:#955b09}
@media(prefers-color-scheme:dark){:root{--bg:#0d1515;--paper:#152221;--ink:#eff6f5;--dim:#a6bcb9;--line:#2c403e;--accent:#79e0c8;--tint:#193d35;--warn:#ffd392}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,sans-serif;overflow-wrap:anywhere}
main{width:min(900px,92%);margin:clamp(24px,6vw,68px) auto}header,.row,nav div{display:flex;align-items:center;justify-content:space-between;gap:12px}
h1,h2,p,dl,dd,ul{margin:0}h1{font-size:clamp(24px,4vw,34px);letter-spacing:-.04em}h2{font-size:17px;margin-bottom:16px}
.badge{flex:none;border:1px solid var(--line);border-radius:20px;padding:4px 14px;color:var(--dim)}.ok{background:var(--tint);color:var(--accent);border-color:transparent}.warn{color:var(--warn)}
section{background:var(--paper);border:1px solid var(--line);border-radius:18px;padding:clamp(18px,3vw,30px);margin-top:18px;min-width:0}
strong{font-size:26px;font-weight:620;letter-spacing:-.025em}small,p,dt{font-size:13px;color:var(--dim)}dd,strong{font-variant-numeric:tabular-nums}
progress{display:block;width:100%;height:12px;accent-color:var(--accent);margin:14px 0 20px}dl{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.meta{display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px;margin-top:18px;padding-top:12px;border-top:1px solid var(--line)}
.grid{display:grid;grid-template-columns:minmax(0,1fr) 280px;gap:18px}nav div{flex-wrap:wrap;padding:12px 0;border-top:1px solid var(--line)}
a{color:var(--accent);font-weight:550;text-underline-offset:4px}a:hover{text-decoration-thickness:2px}nav a+a{margin-left:12px}
address{font:13px/1.6 ui-monospace,monospace;padding:12px;background:var(--bg);border-radius:9px;user-select:all}
.qr{text-align:center}svg{display:block;width:min(100%,230px);margin:0 auto 10px;border-radius:9px}ul{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:10px}
li{padding:9px 12px;background:var(--bg);border-radius:8px}aside{margin-top:12px;color:var(--warn)}
@media(max-width:680px){.grid{display:block}dl{grid-template-columns:repeat(2,1fr)}.row{flex-wrap:wrap}nav div{gap:6px}}
</style></head><body><main>
<header><h1>{{.Title}}</h1><span class="badge {{.StatusKind}}">{{.Status}}</span></header>
<section><div class="row"><div><small>已使用</small><br><strong>{{.Used}}</strong> / {{.Total}}</div><div>剩余 {{.Remaining}}</div></div>
<progress aria-label="已用流量占比" max="100" value="{{.Percent}}"></progress>
<dl><div><dt>上传</dt><dd>{{.Up}}</dd></div><div><dt>下载</dt><dd>{{.Down}}</dd></div><div><dt>总流量</dt><dd>{{.Total}}</dd></div></dl>
<p class="meta"><span>到期时间 · {{.Expires}}</span><span>每 {{.UpdateInterval}} 小时更新</span></p></section>
{{if .SubURL}}<div{{if .QR}} class="grid"{{end}}><section><h2>添加订阅</h2><nav>
<div>通用订阅<span><a href="{{.SubURL}}">自动识别</a><a href="{{.Base64URL}}">Base64</a></span></div>
{{if .AllowClash}}<div>Clash / Mihomo<span><a href="{{.InstallClash}}">一键导入</a><a href="{{.ClashURL}}">下载配置</a></span></div>{{end}}
{{if .AllowSingbox}}<div>sing-box<span><a href="{{.InstallSing}}">一键导入</a><a href="{{.SingURL}}">下载配置</a></span></div>{{end}}
{{if .AllowXray}}<div>Xray JSON<a href="{{.XrayURL}}">自动选节点</a></div>{{end}}
<div>分享链接<a href="{{.LinksURL}}">查看纯文本</a></div></nav>
<p>配置内置广告拦截。Apple 更新和 Steam 游戏下载直连，Steam 登录走代理。在 Clash 的 PROXY 或 sing-box 的 proxy 中可切换自动测速和手动选择。Base64 和纯文本只含节点。</p><address>{{.SubURL}}</address></section>
{{if .QR}}<section class="qr"><h2>扫码订阅</h2>{{.QR}}<p>请妥善保管订阅地址和二维码</p></section>{{end}}</div>{{end}}
<section><h2>节点 <small>{{len .NodeNames}}</small></h2><ul>{{range .NodeNames}}<li>{{.}}{{if and $.AllowXray $.XrayURL}} · <a href="{{$.XrayNodeURL .}}">固定此节点下载 Xray 配置</a>{{end}}</li>{{else}}<li>暂无可用节点</li>{{end}}</ul>
{{range .Warnings}}<aside>{{.Reason}}</aside>{{end}}</section>
</main></body></html>`))
