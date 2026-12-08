package mosdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	warmupConcurrency = 8
	warmupQueryTimout = 3 * time.Second
)

// WarmupPack describes a curated set of domains for DNS cache pre-warming.
type WarmupPack struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Description string   `json:"description,omitempty"`
	Domains     []string `json:"domains"`
}

// WarmupDomainResult records the DNS warmup outcome for a single domain.
type WarmupDomainResult struct {
	Domain    string   `json:"domain"`
	OK        bool     `json:"ok"`
	Answers   []string `json:"answers,omitempty"`
	LatencyMs int64    `json:"latency_ms"`
	Error     string   `json:"error,omitempty"`
}

// WarmupResult summarizes a batch DNS cache warmup run.
type WarmupResult struct {
	Target     string               `json:"target"`
	Packs      []string             `json:"packs"`
	Total      int                  `json:"total"`
	Succeeded  int                  `json:"succeeded"`
	Failed     int                  `json:"failed"`
	DurationMs int64                `json:"duration_ms"`
	Results    []WarmupDomainResult `json:"results"`
}

var builtinWarmupPacks = []WarmupPack{
	{
		ID:          "youtube",
		Label:       "YouTube",
		Description: "YouTube web, thumbnails, API, and video CDN domains",
		Domains: []string{
			"www.youtube.com",
			"m.youtube.com",
			"i.ytimg.com",
			"s.ytimg.com",
			"yt3.ggpht.com",
			"youtubei.googleapis.com",
			"jnn-pa.googleapis.com",
			"play.google.com",
			"googlevideo.com",
			"rr1---sn-a5mekn6k.googlevideo.com",
		},
	},
	{
		ID:          "google",
		Label:       "Google",
		Description: "Google Search, Fonts, Static assets, Accounts, Mail, and Drive",
		Domains: []string{
			"www.google.com",
			"apis.google.com",
			"fonts.googleapis.com",
			"fonts.gstatic.com",
			"www.gstatic.com",
			"accounts.google.com",
			"mail.google.com",
			"drive.google.com",
		},
	},
	{
		ID:          "ai",
		Label:       "AI Services",
		Description: "OpenAI, Anthropic Claude, Google Gemini, xAI, and Perplexity",
		Domains: []string{
			"chatgpt.com",
			"api.openai.com",
			"claude.ai",
			"api.anthropic.com",
			"gemini.google.com",
			"generativelanguage.googleapis.com",
			"x.ai",
			"www.perplexity.ai",
		},
	},
	{
		ID:          "github",
		Label:       "GitHub",
		Description: "GitHub web, API, raw content, assets, and Gist",
		Domains: []string{
			"github.com",
			"api.github.com",
			"raw.githubusercontent.com",
			"objects.githubusercontent.com",
			"assets-cdn.github.com",
			"gist.github.com",
		},
	},
	{
		ID:          "social",
		Label:       "Social & Messaging",
		Description: "X/Twitter, Discord, Telegram Web, and Reddit",
		Domains: []string{
			"x.com",
			"api.x.com",
			"pbs.twimg.com",
			"abs.twimg.com",
			"discord.com",
			"gateway.discord.gg",
			"web.telegram.org",
			"www.reddit.com",
		},
	},
	{
		ID:          "cn",
		Label:       "China Domestic",
		Description: "Common domestic CN portals and APIs",
		Domains: []string{
			"www.baidu.com",
			"www.taobao.com",
			"www.jd.com",
			"www.bilibili.com",
			"api.bilibili.com",
			"weixin.qq.com",
			"wx.qq.com",
			"www.zhihu.com",
		},
	},
}

var builtinWarmupPackMap = func() map[string]WarmupPack {
	m := make(map[string]WarmupPack, len(builtinWarmupPacks))
	for _, p := range builtinWarmupPacks {
		m[p.ID] = p
	}
	return m
}()

// AvailableWarmupPacks returns a copy of all built-in scenario warmup packs.
func AvailableWarmupPacks() []WarmupPack {
	out := make([]WarmupPack, len(builtinWarmupPacks))
	for i, p := range builtinWarmupPacks {
		out[i] = WarmupPack{
			ID:          p.ID,
			Label:       p.Label,
			Description: p.Description,
			Domains:     cloneStrings(p.Domains),
		}
	}
	return out
}

// FormatText returns a concise human-readable summary of a WarmupResult.
func (r WarmupResult) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "DNS Warmup (target=%s, total=%d, succeeded=%d, failed=%d, duration=%dms)\n",
		r.Target, r.Total, r.Succeeded, r.Failed, r.DurationMs)
	for _, item := range r.Results {
		if item.OK {
			ans := strings.Join(item.Answers, ", ")
			if ans == "" {
				ans = "(no A records)"
			}
			fmt.Fprintf(&sb, "  [OK]   %-36s %4dms  %s\n", item.Domain, item.LatencyMs, ans)
		} else {
			fmt.Fprintf(&sb, "  [FAIL] %-36s %4dms  %s\n", item.Domain, item.LatencyMs, item.Error)
		}
	}
	return sb.String()
}

var dnsTxID atomic.Uint32

func nextDNSTxID() uint16 {
	for {
		id := uint16(dnsTxID.Add(1))
		if id != 0 {
			return id
		}
	}
}

func resolveWarmupDomains(packs []string, customDomains []string) ([]string, []string, error) {
	packIDs := sanitizePackIDs(packs)
	for _, id := range packIDs {
		if _, ok := builtinWarmupPackMap[id]; !ok {
			return nil, nil, fmt.Errorf("%w: unknown warmup pack %q", ErrInvalidConfig, id)
		}
	}

	seen := make(map[string]struct{})
	var domains []string
	addDomain := func(raw string) {
		d := normalizeDomain(raw)
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}

	for _, id := range packIDs {
		for _, d := range builtinWarmupPackMap[id].Domains {
			addDomain(d)
		}
	}
	for _, d := range customDomains {
		addDomain(d)
	}

	return packIDs, domains, nil
}

func runWarmup(ctx context.Context, target string, packs []string, customDomains []string, timeout time.Duration) (WarmupResult, error) {
	if strings.TrimSpace(target) == "" {
		target = DefaultWarmupTarget
	}
	if timeout <= 0 {
		timeout = warmupQueryTimout
	}

	packIDs, domains, err := resolveWarmupDomains(packs, customDomains)
	if err != nil {
		return WarmupResult{}, err
	}

	start := time.Now()
	results := make([]WarmupDomainResult, len(domains))

	if len(domains) > 0 {
		workers := warmupConcurrency
		if workers > len(domains) {
			workers = len(domains)
		}

		jobs := make(chan int, len(domains))
		for i := range domains {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					results[idx] = queryUDPDNS(ctx, target, domains[idx], timeout)
				}
			}()
		}
		wg.Wait()
	}

	succeeded := 0
	failed := 0
	for _, r := range results {
		if r.OK {
			succeeded++
		} else {
			failed++
		}
	}

	return WarmupResult{
		Target:     target,
		Packs:      packIDs,
		Total:      len(domains),
		Succeeded:  succeeded,
		Failed:     failed,
		DurationMs: time.Since(start).Milliseconds(),
		Results:    results,
	}, nil
}

// buildDNSQueryA builds a standard RFC 1035 UDP DNS A-record query packet
// without any EDNS OPT pseudo-record.
func buildDNSQueryA(id uint16, domain string) ([]byte, error) {
	d := normalizeDomain(domain)
	if d == "" || len(d) > 253 {
		return nil, fmt.Errorf("invalid domain %q", domain)
	}

	labels := strings.Split(d, ".")
	qnameLen := 1 // terminating 0x00
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid label %q in domain %q", lbl, domain)
		}
		qnameLen += 1 + len(lbl)
	}

	// 12-byte header + qname + 2-byte QTYPE + 2-byte QCLASS
	pkt := make([]byte, 12+qnameLen+4)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	// ANCOUNT=0, NSCOUNT=0, ARCOUNT=0 (no EDNS)

	off := 12
	for _, lbl := range labels {
		pkt[off] = byte(len(lbl))
		off++
		copy(pkt[off:], lbl)
		off += len(lbl)
	}
	pkt[off] = 0
	off++

	binary.BigEndian.PutUint16(pkt[off:off+2], 1) // QTYPE = A (1)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], 1) // QCLASS = IN (1)
	return pkt, nil
}

func queryUDPDNS(ctx context.Context, target, domain string, timeout time.Duration) WarmupDomainResult {
	start := time.Now()
	res := WarmupDomainResult{Domain: domain}

	if err := ctx.Err(); err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	txID := nextDNSTxID()
	reqPkt, err := buildDNSQueryA(txID, domain)
	if err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(qctx, "udp", target)
	if err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer conn.Close()

	if deadline, ok := qctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	if _, err := conn.Write(reqPkt); err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}

	answers, rcode, perr := parseDNSResponse(buf[:n], txID)
	if perr != nil {
		res.Error = perr.Error()
		return res
	}
	if rcode != 0 {
		res.Error = fmt.Sprintf("dns rcode %s (%d)", dnsRcodeName(rcode), rcode)
		return res
	}

	res.OK = true
	res.Answers = answers
	return res
}

func parseDNSResponse(pkt []byte, expectedID uint16) ([]string, uint8, error) {
	if len(pkt) < 12 {
		return nil, 0, errors.New("dns response too short")
	}
	respID := binary.BigEndian.Uint16(pkt[0:2])
	if respID != expectedID {
		return nil, 0, fmt.Errorf("dns transaction id mismatch: got %d want %d", respID, expectedID)
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errors.New("dns packet is not a response")
	}
	rcode := uint8(flags & 0x000F)
	if rcode != 0 {
		return nil, rcode, nil
	}

	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			return nil, 0, err
		}
		if next+4 > len(pkt) {
			return nil, 0, errors.New("truncated dns question")
		}
		off = next + 4
	}

	var answers []string
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			break
		}
		if next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			break
		}
		if rrType == 1 && rdLen == 4 { // A record
			answers = append(answers, net.IP(pkt[rdataStart:rdataEnd]).String())
		}
		off = rdataEnd
	}

	return answers, rcode, nil
}

func skipDNSName(pkt []byte, off int) (int, error) {
	if off < 0 || off >= len(pkt) {
		return 0, errors.New("dns name offset out of bounds")
	}
	for jumps := 0; jumps < 128; jumps++ {
		if off >= len(pkt) {
			return 0, errors.New("truncated dns name")
		}
		length := int(pkt[off])
		if length == 0 {
			return off + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, errors.New("truncated dns compression pointer")
			}
			return off + 2, nil
		}
		if length&0xC0 != 0 {
			return 0, errors.New("invalid dns label type")
		}
		off += 1 + length
	}
	return 0, errors.New("dns name exceeded maximum labels")
}

func dnsRcodeName(rcode uint8) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE_%d", rcode)
	}
}
