package aiwork

import (
	"net/url"
	"strings"
)

// Provider is the CPA credential provider identifier for every AiWork account.
const Provider = "aiwork"

// Site identifiers. CN and Overseas are strictly isolated: an account captured
// from one state directory must never be written into the other.
const (
	SiteCN       = "aiwork-cn"
	SiteOverseas = "aiwork-overseas"
)

// Site is one deployment flavour of AiWork (DTCoder). Everything that differs
// between CN and Overseas is captured here so the rest of the plugin stays
// site-agnostic.
type Site struct {
	ID             string
	Name           string
	Distribution   string // product_distribution sent to _agentix ACP endpoints
	OwnerScope     string // aiwork.active_login.owner_distribution
	AuthBaseURL    string
	WebURL         string
	RouterBaseURL  string
	AcceptLanguage string
	ModelPrefix    string
	StateDirName   string // directory under %USERPROFILE%
	DesktopExe     string
	CLIExe         string
	// CheckinSupported reports whether the deployment exposes the daily
	// sign-in activity. The Overseas site has no check-in feature: its
	// /api/v1/activity/available endpoint answers HTTP 500 INTERNAL_ERROR
	// (verified 2026-12-30), so it must never be scheduled, probed or claimed.
	CheckinSupported bool
}

var sites = []Site{
	{
		ID:               SiteCN,
		Name:             "AiWork 国内版",
		Distribution:     "external",
		OwnerScope:       "external",
		AuthBaseURL:      "https://aiwork.dtagi.cn",
		WebURL:           "https://aiwork.dtagi.cn",
		RouterBaseURL:    "https://aiwork-api.dtagi.cn/v1",
		AcceptLanguage:   "zh-CN",
		ModelPrefix:      "aw-cn/",
		StateDirName:     ".agentix",
		DesktopExe:       `C:\Program Files\AiWorkCN\AiWorkDesktop.exe`,
		CLIExe:           `AiWorkCN\program\bin\aiworkcn.exe`, // relative to %APPDATA%
		CheckinSupported: true,
	},
	{
		ID:               SiteOverseas,
		Name:             "AiWork 海外版",
		Distribution:     "global",
		OwnerScope:       "global",
		AuthBaseURL:      "https://aiwork.dtagi.ai",
		WebURL:           "https://aiwork.dtagi.ai",
		RouterBaseURL:    "https://aiwork-api.dtagi.ai/v1",
		AcceptLanguage:   "en-US",
		ModelPrefix:      "aw-ai/",
		StateDirName:     ".agentix-global",
		DesktopExe:       `C:\Program Files\AiWorkOverseas\AiWorkDesktop.exe`,
		CLIExe:           `AiWorkOverseas\program\bin\aiworkcli.exe`, // relative to %APPDATA%
		CheckinSupported: false,                                      // no sign-in activity on the Overseas deployment
	},
}

// allowedHosts is the complete outbound host whitelist for both sites.
var allowedHosts = map[string]struct{}{
	"aiwork.dtagi.cn":     {},
	"aiwork.dtagi.ai":     {},
	"aiwork-api.dtagi.cn": {},
	"aiwork-api.dtagi.ai": {},
}

// AllSites returns the supported sites in stable order.
func AllSites() []Site {
	out := make([]Site, len(sites))
	copy(out, sites)
	return out
}

// SelectSite resolves a site id such as "aiwork-cn" or "aiwork-overseas".
func SelectSite(id string) (Site, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(id))
	for _, s := range sites {
		if s.ID == trimmed {
			return s, true
		}
	}
	return Site{}, false
}

// CheckinSupported reports whether the given site id exposes the daily
// check-in activity (only the CN deployment does).
func CheckinSupported(siteID string) bool {
	s, ok := SelectSite(siteID)
	return ok && s.CheckinSupported
}

// siteForAuthBaseURL maps a stored base_url back to a site. Used when a
// credential's explicit site field is missing.
func siteForAuthBaseURL(raw string) (Site, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return Site{}, false
	}
	host := strings.ToLower(u.Hostname())
	for _, s := range sites {
		if base, err := url.Parse(s.AuthBaseURL); err == nil && strings.EqualFold(base.Hostname(), host) {
			return s, true
		}
	}
	return Site{}, false
}

// AllowedReports whether rawURL may be contacted by this plugin: scheme https,
// no userinfo, and host on the whitelist.
func Allowed(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	_, ok := allowedHosts[strings.ToLower(u.Hostname())]
	return ok
}

// sameHost reports whether two URLs share an origin (scheme + host + port).
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
