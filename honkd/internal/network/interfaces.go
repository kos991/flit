package network

import (
	"fmt"
	"net/netip"
	"strings"
)

// Stanza represents a parsed `iface <name> <family> <method>` block in /etc/network/interfaces.
type Stanza struct {
	Interface string
	Family    string
	Method    string
	Address   string
	Netmask   string
	Gateway   string
	DNS       []string
	Indent    string
	StartLine int
	EndLine   int // exclusive
}

// InterfacesFile holds the parsed stanzas and line-ending metadata of /etc/network/interfaces.
type InterfacesFile struct {
	Stanzas []Stanza
	EOL     string
	lines   []string
	hasEOF  bool // trailing newline at EOF
}

// ParseInterfaces parses Debian ifupdown /etc/network/interfaces content.
func ParseInterfaces(content string) (*InterfacesFile, error) {
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}

	hasEOF := strings.HasSuffix(content, "\n")
	rawLines := strings.Split(content, "\n")
	if hasEOF && len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	lines := make([]string, len(rawLines))
	for i, l := range rawLines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}

	res := &InterfacesFile{
		EOL:    eol,
		lines:  lines,
		hasEOF: hasEOF,
	}

	var cur *Stanza
	flush := func(endIdx int) {
		if cur == nil {
			return
		}
		cur.EndLine = endIdx
		finalizeStanza(cur)
		res.Stanzas = append(res.Stanzas, *cur)
		cur = nil
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Strip inline comment only when preceded by whitespace? In interfaces(5),
		// comments are lines starting with '#'; however, handle fields safely.
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}

		if isTopLevelDirective(fields[0]) {
			flush(i)
			if fields[0] == "iface" && len(fields) >= 4 {
				cur = &Stanza{
					Interface: fields[1],
					Family:    fields[2],
					Method:    fields[3],
					StartLine: i,
					DNS:       []string{},
				}
			}
			continue
		}

		if cur != nil {
			if cur.Indent == "" {
				if indent := leadingWhitespace(line); indent != "" {
					cur.Indent = indent
				}
			}
			key := fields[0]
			switch key {
			case "address":
				if len(fields) >= 2 && cur.Address == "" {
					cur.Address = fields[1]
				}
			case "netmask":
				if len(fields) >= 2 && cur.Netmask == "" {
					cur.Netmask = fields[1]
				}
			case "gateway":
				if len(fields) >= 2 && cur.Gateway == "" {
					cur.Gateway = fields[1]
				}
			case "dns-nameservers":
				for _, ns := range fields[1:] {
					if strings.HasPrefix(ns, "#") {
						break
					}
					cur.DNS = append(cur.DNS, ns)
				}
			}
		}
	}
	flush(len(lines))

	return res, nil
}

// FindIPv4Stanza returns the first `iface <iface> inet ...` stanza in the file.
func (f *InterfacesFile) FindIPv4Stanza(iface string) (*Stanza, bool) {
	if f == nil {
		return nil, false
	}
	for i := range f.Stanzas {
		if f.Stanzas[i].Interface == iface && f.Stanzas[i].Family == "inet" {
			st := f.Stanzas[i]
			return &st, true
		}
	}
	return nil, false
}

// FirstConfigurableInterface returns the first non-loopback, non-dae0 `inet` stanza interface name.
func (f *InterfacesFile) FirstConfigurableInterface() string {
	if f == nil {
		return ""
	}
	for _, st := range f.Stanzas {
		if st.Family == "inet" && st.Interface != "" && st.Interface != "lo" && st.Interface != "dae0" {
			return st.Interface
		}
	}
	return ""
}

// RenderInterfaces updates only the target interface's `inet` stanza with the
// given IPv4 CIDR address and IPv4 gateway, preserving all other stanzas,
// `source`, `auto`, `lo`, comments, `dns-nameservers`, indentation, and line endings.
//
// When converting `inet dhcp` to `inet static`, it updates the iface line and
// inserts `address` and `gateway`. When old-style `address` + `netmask` is
// present, it converts `address` to CIDR and removes the `netmask` line.
func RenderInterfaces(content, targetIface, addressCIDR, gateway string) (string, error) {
	parsed, err := ParseInterfaces(content)
	if err != nil {
		return "", err
	}
	stanza, ok := parsed.FindIPv4Stanza(targetIface)
	if !ok {
		return "", fmt.Errorf("%w: 配置文件中未找到网卡 %s 的 inet 配置段", ErrInvalidNetwork, targetIface)
	}

	indent := stanza.Indent
	if indent == "" {
		indent = "    "
	}

	// Build replacement lines for [stanza.StartLine, stanza.EndLine).
	newStanzaLines := make([]string, 0, stanza.EndLine-stanza.StartLine+2)

	// 1. Update `iface <name> inet <method>` -> `iface <name> inet static`
	ifaceLine := parsed.lines[stanza.StartLine]
	newStanzaLines = append(newStanzaLines, rewriteIfaceLineStatic(ifaceLine))

	addrReplaced := false
	gwReplaced := false
	addrInsertIdx := 1 // right after iface line if no existing address line

	for i := stanza.StartLine + 1; i < stanza.EndLine; i++ {
		line := parsed.lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			newStanzaLines = append(newStanzaLines, line)
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			newStanzaLines = append(newStanzaLines, line)
			continue
		}

		lineIndent := leadingWhitespace(line)
		if lineIndent == "" {
			lineIndent = indent
		}

		switch fields[0] {
		case "address":
			if !addrReplaced {
				newStanzaLines = append(newStanzaLines, lineIndent+"address "+addressCIDR)
				addrReplaced = true
				addrInsertIdx = len(newStanzaLines)
			}
			// Duplicate address lines inside the same stanza are dropped.
		case "netmask":
			// Always drop legacy netmask lines since address is written in CIDR form.
		case "gateway":
			if !gwReplaced {
				newStanzaLines = append(newStanzaLines, lineIndent+"gateway "+gateway)
				gwReplaced = true
			}
		default:
			newStanzaLines = append(newStanzaLines, line)
		}
	}

	// Insert missing address and/or gateway right after iface line (or after address line).
	if !addrReplaced && !gwReplaced {
		// Find position before trailing blank lines/comments at end of stanza if any,
		// or simply right after `iface ...` line.
		inserted := make([]string, 0, len(newStanzaLines)+2)
		inserted = append(inserted, newStanzaLines[:1]...)
		inserted = append(inserted, indent+"address "+addressCIDR)
		inserted = append(inserted, indent+"gateway "+gateway)
		inserted = append(inserted, newStanzaLines[1:]...)
		newStanzaLines = inserted
	} else {
		if !addrReplaced {
			inserted := make([]string, 0, len(newStanzaLines)+1)
			inserted = append(inserted, newStanzaLines[:1]...)
			inserted = append(inserted, indent+"address "+addressCIDR)
			inserted = append(inserted, newStanzaLines[1:]...)
			newStanzaLines = inserted
			addrInsertIdx = 2
		}
		if !gwReplaced {
			if addrInsertIdx < 1 || addrInsertIdx > len(newStanzaLines) {
				addrInsertIdx = 1
			}
			inserted := make([]string, 0, len(newStanzaLines)+1)
			inserted = append(inserted, newStanzaLines[:addrInsertIdx]...)
			inserted = append(inserted, indent+"gateway "+gateway)
			inserted = append(inserted, newStanzaLines[addrInsertIdx:]...)
			newStanzaLines = inserted
		}
	}

	outLines := make([]string, 0, len(parsed.lines)+2)
	outLines = append(outLines, parsed.lines[:stanza.StartLine]...)
	outLines = append(outLines, newStanzaLines...)
	outLines = append(outLines, parsed.lines[stanza.EndLine:]...)

	out := strings.Join(outLines, parsed.EOL)
	if parsed.hasEOF {
		out += parsed.EOL
	}
	return out, nil
}

func finalizeStanza(s *Stanza) {
	if s.DNS == nil {
		s.DNS = []string{}
	}
	if s.Address != "" {
		if p, err := netip.ParsePrefix(s.Address); err == nil && p.Addr().Is4() {
			s.Address = p.String()
		} else if ip, err := netip.ParseAddr(s.Address); err == nil && ip.Is4() && s.Netmask != "" {
			if ones, ok := netmaskToPrefixLen(s.Netmask); ok && ones > 0 {
				s.Address = netip.PrefixFrom(ip, ones).String()
			}
		}
	}
	if s.Gateway != "" {
		if gw, err := netip.ParseAddr(s.Gateway); err == nil && gw.Is4() {
			s.Gateway = gw.String()
		}
	}
}

func isTopLevelDirective(kw string) bool {
	if strings.HasPrefix(kw, "allow-") {
		return true
	}
	switch kw {
	case "iface", "auto", "mapping", "source", "source-directory", "rename", "template":
		return true
	default:
		return false
	}
}

func leadingWhitespace(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '\t' {
			return s[:i]
		}
	}
	return ""
}

func rewriteIfaceLineStatic(line string) string {
	lead := leadingWhitespace(line)
	trimmed := strings.TrimSpace(line)
	fields := strings.Fields(trimmed)
	if len(fields) >= 4 && fields[0] == "iface" {
		fields[3] = "static"
		return lead + strings.Join(fields, " ")
	}
	return line
}
