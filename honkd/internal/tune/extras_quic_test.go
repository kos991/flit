package tune

import (
	"strings"
	"testing"
)

func TestRenderQuicRejectNft_ExemptIPs(t *testing.T) {
	base := RenderQuicRejectNft(nil)
	if !strings.Contains(base, "ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8 } udp dport 443 reject") {
		t.Fatalf("unexpected default quic reject ruleset:\n%s", base)
	}
	if strings.Contains(base, "ip6 daddr") {
		t.Fatalf("should not emit ip6 rule without v6 exempts:\n%s", base)
	}

	withNodes := RenderQuicRejectNft([]string{"203.0.113.5", "198.51.100.9", "203.0.113.5", "2001:db8::1", "not-an-ip"})
	if !strings.Contains(withNodes, "127.0.0.0/8, 198.51.100.9, 203.0.113.5 } udp dport 443 reject") {
		t.Fatalf("missing sorted deduplicated v4 exempt IPs:\n%s", withNodes)
	}
	if !strings.Contains(withNodes, "ip6 daddr != { ::1, fe80::/10, fc00::/7, 2001:db8::1 } udp dport 443 reject") {
		t.Fatalf("missing v6 exempt IP:\n%s", withNodes)
	}
	if !strings.Contains(withNodes, "chain forward") {
		t.Fatalf("missing forward chain:\n%s", withNodes)
	}
}
