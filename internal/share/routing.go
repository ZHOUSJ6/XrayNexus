package share

// Only public release URLs may be embedded in profiles. A server's configured
// mirror may be private or contain credentials.
const (
	DefaultGeoSiteURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	DefaultGeoIPURL   = "https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat"
)

// GeoSiteDomains keeps exact hosts distinct from suffix matches.
type GeoSiteDomains struct {
	Suffix, Full []string
}

func (a GeoSiteDomains) Count() int { return len(a.Suffix) + len(a.Full) }

// Keep the previous small fallback only when no GeoSite data is available.
var fallbackAds = []string{
	"doubleclick.net", "googlesyndication.com", "googleadservices.com",
	"app-measurement.com", "adjust.com", "adservice.google.com",
}

// Keep common mainland services direct even before the first GeoSite update.
var fallbackMainland = []string{
	"baidu.com", "bdstatic.com", "qq.com", "gtimg.com", "weixin.com",
	"taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "alipay.com", "jd.com", "360buyimg.com",
	"bilibili.com", "bilivideo.com", "hdslb.com", "douyin.com", "douyincdn.com",
	"163.com", "126.com", "weibo.com", "zhihu.com", "zhimg.com", "xiaohongshu.com",
	"meituan.com", "dianping.com", "amap.com", "mi.com", "huawei.com", "tencent.com",
}

// Match literal local addresses without looking up unmatched domains.
var localNetworks = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

// Explicit direct and proxy exceptions precede mainland lists and the proxy default.
var directDomains = []string{
	"localhost", "local", "lan", "home.arpa", "cn", "xn--fiqs8s", "xn--fiqz9s",

	// Apple update catalogs, verification, recovery, App Store and payloads.
	"appldnld.apple.com", "configuration.apple.com", "gdmf.apple.com", "gdmf-ados.apple.com",
	"gg.apple.com", "gs.apple.com", "gsra.apple.com", "ig.apple.com", "mesu.apple.com",
	"oscdn.apple.com", "osrecovery.apple.com", "skl.apple.com", "swcdn.apple.com",
	"swdist.apple.com", "swdownload.apple.com", "swscan.apple.com", "xp.apple.com",
	"wkms-public.apple.com", "fcs-keys-pub-prod.cdn-apple.com",
	"updates.cdn-apple.com", "updates-http.cdn-apple.com", "download.developer.apple.com",
	"apps.apple.com", "itunes.apple.com", "mzstatic.com",

	// SteamPipe and client updates must precede the Steam login/store suffix.
	"steamcontent.com", "content.steamchina.com", "content.steampowered.com",
	"content-origin.steampowered.com", "client-download.steampowered.com",
	"client-update.steampowered.com", "client-update.queniuqe.com", "wmsjsteam.com",
	"client-update.steamstatic.com", "client-update.akamai.steamstatic.com", "client-update.fastly.steamstatic.com",
	"steampipe.akamaized.net", "steampipe-kr.akamaized.net", "steampipe-partner.akamaized.net",
	"dl.steam.clngaa.com", "dl.steam.ksyna.com", "st.dl.bscstorage.net", "st.dl.eccdnx.com",
	"st.dl.pinyuncloud.com", "xz.pphimalayanrt.com", "steampipe.steamcontent.tnkjmec.com",
	"steampowered.com.8686c.com", "steamstatic.com.8686c.com",

	// Other game downloads and Microsoft delivery endpoints.
	"download.epicgames.com", "download2.epicgames.com", "download3.epicgames.com",
	"download4.epicgames.com", "epicgames-download1.akamaized.net", "epicgamescdn.com",
	"dl.playstation.net", "assets1.xboxlive.com", "assets2.xboxlive.com", "packagespc.xboxlive.com",
	"windowsupdate.com", "windowsupdate.microsoft.com", "update.microsoft.com", "download.microsoft.com",
	"delivery.mp.microsoft.com", "do.dsp.mp.microsoft.com", "officecdn.microsoft.com",
	"download.prss.microsoft.com", "download.visualstudio.microsoft.com",

	// Mainland-accessible download, font and connectivity hosts under otherwise
	// proxied Google suffixes.
	"dl.google.com", "dl.l.google.com", "redirector.gvt1.com", "fonts.googleapis.com",
	"fonts.gstatic.com", "fontfiles.googleapis.com", "connectivitycheck.gstatic.com",
	"clientservices.googleapis.com", "c.android.clients.google.com", "tools.google.com",
	"update.googleapis.com", "safebrowsing.googleapis.com", "download.tensorflow.google.com",
	"www.gstatic.com", "ssl.gstatic.com", "redirector.gcpcdn.gvt1.com",
}

var proxyDomains = []string{
	// Web login, authentication API, CM sessions, store, community and their assets.
	"steampowered.com", "steamserver.net", "steamcommunity.com", "steamstatic.com",
	"steam-chat.com", "steam-api.com", "cdn.steamusercontent.com", "images.akamai.steamusercontent.com", "s.team",
	"steamcommunity-a.akamaihd.net", "steamstore-a.akamaihd.net", "steamuserimages-a.akamaihd.net",

	// AI and development.
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com",
	"anthropic.com", "claude.ai", "claude.com", "claude.app", "claudeusercontent.com",
	"perplexity.ai", "x.ai", "grok.com", "copilot.microsoft.com", "cursor.com", "cursor.sh",
	"huggingface.co", "hf.co", "github.com", "github.io", "githubassets.com", "githubusercontent.com",
	"githubcopilot.com", "ghcr.io", "gitlab.com", "gitlab.net", "docker.com", "docker.io",
	"dockerstatic.com", "golang.org", "github.blog", "addons.mozilla.org",

	// Search, collaboration and reference.
	"google.com", "google.com.hk", "google.co.jp", "google.co.uk", "google.com.tw",
	"google.com.sg", "googleapis.com", "gstatic.com", "googleusercontent.com", "gmail.com",
	"googlemail.com", "googledrive.com", "google.dev", "googleblog.com", "g.co", "goo.gl",
	"gvt1.com", "gvt2.com", "ggpht.com", "googlevideo.com", "googleapis.dev", "blogspot.com",
	"android.com", "firebaseio.com", "appspot.com", "api.recaptcha.net", "api-verify.recaptcha.net", "global.bing.com",
	"dropbox.com", "dropboxapi.com", "dropboxusercontent.com",
	"wikipedia.org", "wikimedia.org", "wiktionary.org", "archive.org", "medium.com",
	"nytimes.com", "bbc.com", "bbc.co.uk", "wsj.com", "bloomberg.com", "reuters.com",

	// Messaging, social networks and media, including their static resources.
	"telegram.org", "telegram.me", "telegram.dog", "t.me", "telegra.ph", "cdn-telegram.org",
	"signal.org", "whatsapp.com", "whatsapp.net", "discord.com", "discord.gg", "discordapp.com",
	"discordapp.net", "facebook.com", "facebook.net", "fbcdn.net", "fb.com", "fb.me",
	"messenger.com", "instagram.com", "cdninstagram.com", "threads.net", "threads.com",
	"x.com", "twitter.com", "twimg.com", "t.co", "reddit.com", "redd.it", "redditmedia.com",
	"redditstatic.com", "tumblr.com", "pinterest.com", "pinimg.com", "pixiv.net", "pximg.net",
	"youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "youtubekids.com",
	"tiktok.com", "tiktokcdn.com", "tiktokv.com", "netflix.com", "netflix.net", "nflxvideo.net",
	"nflximg.net", "nflxso.net", "nflxext.com", "disneyplus.com", "disney-plus.net", "dssott.com",
	"spotify.com", "scdn.co", "spotifycdn.com", "twitch.tv", "ttvnw.net", "jtvnw.net",
}

// Telegram clients also connect to IP literals. https://core.telegram.org/resources/cidr.txt
var proxyNetworks = []string{
	"91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22", "91.108.12.0/22",
	"149.154.160.0/20", "91.105.192.0/23", "91.108.20.0/22", "185.76.151.0/24",
	"2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48", "2001:b28:f23c::/48", "2a0a:f280::/32",
}

const testURL = "https://www.gstatic.com/generate_204"

func reservedNames(target string) nameSet {
	switch target {
	case "clash":
		return nameSet{"PROXY": 1, "自动选择": 1, "DIRECT": 1, "REJECT": 1, "REJECT-DROP": 1, "GLOBAL": 1, "PASS": 1, "COMPATIBLE": 1}
	case "singbox":
		return nameSet{"proxy": 1, "auto": 1, "direct": 1}
	}
	return nameSet{}
}
