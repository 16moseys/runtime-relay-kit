package main

import (
	"net/netip"
	"os"
	"strings"
)

// defaultSanctionedTLDs contains ccTLDs (ASCII, Punycode IDN, and Unicode IDN)
// for sanctioned jurisdictions (25 countries + historical .su; preserves .hk, .mo, .ua):
//   - Comprehensive + RU/BY/CN: IR, KP, CU, SY, RU (+ .su), BY, CN
//   - Extended OFAC country programs: VE, MM, AF, ZW, SD, SS, YE, LY, SO, IQ, LB, NI, CD, CF, ML, ET, HT, ER
var defaultSanctionedTLDs = map[string]bool{
	"ir": true, "xn--mgba3a4f16a": true, "ایران": true,
	"kp": true,
	"cu": true,
	"sy": true, "xn--ogbpf8fl": true, "سوريا": true,
	"ru": true, "su": true, "xn--p1ai": true, "рф": true,
	"by": true, "xn--90ais": true, "бел": true,
	"cn": true, "xn--fiqs8s": true, "xn--fiqz9s": true, "中国": true, "中國": true,
	"ve": true, "mm": true, "af": true, "zw": true,
	"sd": true, "xn--mgbpl2fh": true, "سودان": true,
	"ss": true,
	"ye": true, "xn--mgb2ddes": true, "اليمن": true,
	"ly": true, "so": true, "iq": true, "lb": true, "ni": true,
	"cd": true, "cf": true, "ml": true, "et": true, "ht": true, "er": true,
}

func isExtraBlockedTLD(tld string) bool {
	for _, envName := range []string{"SW_WORKER_BLOCKED_TLDS", "EGRESS_BLOCKED_TLDS"} {
		raw := strings.TrimSpace(os.Getenv(envName))
		if raw == "" {
			continue
		}
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t'
		}) {
			s := strings.ToLower(strings.Trim(strings.TrimSpace(part), "."))
			if s != "" && s == tld {
				return true
			}
		}
	}
	return false
}

// IsSanctionedHost reports whether host ends in a built-in sanctioned jurisdiction ccTLD
// or an extra TLD configured via SW_WORKER_BLOCKED_TLDS / EGRESS_BLOCKED_TLDS.
func IsSanctionedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	dot := strings.LastIndexByte(h, '.')
	if dot < 0 || dot == len(h)-1 {
		return false
	}
	tld := h[dot+1:]
	if defaultSanctionedTLDs[tld] {
		return true
	}
	return isExtraBlockedTLD(tld)
}
