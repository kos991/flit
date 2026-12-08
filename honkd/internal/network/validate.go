package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	// ErrInvalidNetwork indicates invalid interface name, IPv4 CIDR, or gateway configuration.
	ErrInvalidNetwork = errors.New("invalid network configuration")
)

// ValidateInterfaceName checks that iface is a valid, non-virtual target LAN interface name
// and explicitly excludes loopback ("lo") and dae virtual interface ("dae0").
func ValidateInterfaceName(iface string) (string, error) {
	name := strings.TrimSpace(iface)
	if name == "" {
		return "", fmt.Errorf("%w: 网卡名称不能为空", ErrInvalidNetwork)
	}
	if name == "lo" || name == "dae0" {
		return "", fmt.Errorf("%w: 不允许配置系统虚拟网卡 %s", ErrInvalidNetwork, name)
	}
	if len(name) > 15 {
		return "", fmt.Errorf("%w: 网卡名称长度不能超过 15 个字符", ErrInvalidNetwork)
	}
	if strings.HasPrefix(name, "-") {
		return "", fmt.Errorf("%w: 非法网卡名称 %q", ErrInvalidNetwork, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == ':' || c == '-'
		if !valid {
			return "", fmt.Errorf("%w: 网卡名称包含非法字符 %q", ErrInvalidNetwork, name)
		}
	}
	return name, nil
}

// ValidateIPv4Config validates an IPv4 CIDR address and IPv4 gateway according to:
//   - address: valid IPv4 CIDR with prefix in [/8, /30]; host IP must not be
//     network, broadcast, loopback, multicast, unspecified, or link-local.
//   - gateway: valid IPv4 address in the same subnet, not equal to host IP,
//     and not the subnet network or broadcast address.
//
// It returns canonicalized (addressCIDR, gatewayIP, nil) on success.
func ValidateIPv4Config(address, gateway string) (string, string, error) {
	addrStr := strings.TrimSpace(address)
	if addrStr == "" {
		return "", "", fmt.Errorf("%w: 本机 IPv4 地址不能为空", ErrInvalidNetwork)
	}

	prefix, err := netip.ParsePrefix(addrStr)
	if err != nil {
		return "", "", fmt.Errorf("%w: 本机地址格式无效（需要 IPv4 CIDR，如 192.168.8.41/24）", ErrInvalidNetwork)
	}
	if !prefix.Addr().Is4() {
		return "", "", fmt.Errorf("%w: 仅支持 IPv4 CIDR 地址", ErrInvalidNetwork)
	}
	bits := prefix.Bits()
	if bits < 8 || bits > 30 {
		return "", "", fmt.Errorf("%w: 子网掩码前缀必须在 /8 到 /30 之间", ErrInvalidNetwork)
	}

	hostIP := prefix.Addr()
	if err := checkForbiddenHostIPv4(hostIP); err != nil {
		return "", "", err
	}

	ipUint := ipv4ToUint32(hostIP)
	mask := uint32(0xffffffff) << (32 - bits)
	netUint := ipUint & mask
	bcastUint := netUint | ^mask

	if ipUint == netUint {
		return "", "", fmt.Errorf("%w: 本机地址不能是网段网络号", ErrInvalidNetwork)
	}
	if ipUint == bcastUint {
		return "", "", fmt.Errorf("%w: 本机地址不能是网段广播地址", ErrInvalidNetwork)
	}

	gwStr := strings.TrimSpace(gateway)
	if gwStr == "" {
		return "", "", fmt.Errorf("%w: 上级网关不能为空", ErrInvalidNetwork)
	}
	gwIP, err := netip.ParseAddr(gwStr)
	if err != nil || !gwIP.Is4() {
		return "", "", fmt.Errorf("%w: 上级网关必须是合法的 IPv4 地址", ErrInvalidNetwork)
	}
	if err := checkForbiddenHostIPv4(gwIP); err != nil {
		return "", "", fmt.Errorf("%w: 上级网关地址无效（%v）", ErrInvalidNetwork, err)
	}
	if !prefix.Contains(gwIP) {
		return "", "", fmt.Errorf("%w: 上级网关必须与本机地址处于同一网段", ErrInvalidNetwork)
	}
	if gwIP == hostIP {
		return "", "", fmt.Errorf("%w: 上级网关不能与本机地址相同", ErrInvalidNetwork)
	}

	gwUint := ipv4ToUint32(gwIP)
	if gwUint == netUint {
		return "", "", fmt.Errorf("%w: 上级网关不能是网段网络号", ErrInvalidNetwork)
	}
	if gwUint == bcastUint {
		return "", "", fmt.Errorf("%w: 上级网关不能是网段广播地址", ErrInvalidNetwork)
	}

	canonPrefix := netip.PrefixFrom(hostIP, bits)
	return canonPrefix.String(), gwIP.String(), nil
}

func checkForbiddenHostIPv4(ip netip.Addr) error {
	b := ip.As4()
	if ip.IsUnspecified() || b[0] == 0 {
		return fmt.Errorf("%w: 地址不能是未指定地址 (0.0.0.0/8)", ErrInvalidNetwork)
	}
	if ip.IsLoopback() {
		return fmt.Errorf("%w: 地址不能是回环地址 (127.0.0.0/8)", ErrInvalidNetwork)
	}
	if ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: 地址不能是链路本地地址 (169.254.0.0/16)", ErrInvalidNetwork)
	}
	if ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: 地址不能是组播地址 (224.0.0.0/4)", ErrInvalidNetwork)
	}
	if b == [4]byte{255, 255, 255, 255} {
		return fmt.Errorf("%w: 地址不能是受限广播地址 (255.255.255.255)", ErrInvalidNetwork)
	}
	return nil
}

func ipv4ToUint32(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

// netmaskToPrefixLen converts a dotted-decimal IPv4 netmask (e.g. "255.255.255.0")
// to its prefix length (24). Returns (0, false) if invalid or non-contiguous.
func netmaskToPrefixLen(maskStr string) (int, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(maskStr))
	if err != nil || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	ones, bits := net.IPv4Mask(b[0], b[1], b[2], b[3]).Size()
	if bits != 32 || (ones == 0 && b != [4]byte{}) {
		return 0, false
	}
	return ones, true
}
