package discovery

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

type scanTarget struct {
	local     netip.Addr
	remote    netip.AddrPort
	broadcast bool
}

type interfaceNetwork struct {
	flags    net.Flags
	prefixes []netip.Prefix
}

// 不使用未指定出口的全局广播：macOS/多网卡环境可能没有对应路由。
func systemBroadcastTargets(port uint16) ([]scanTarget, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("读取本机网卡失败：%w", err)
	}
	var networks []interfaceNetwork
	for _, iface := range interfaces {
		if !eligibleInterface(iface.Flags) {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		} // 单个失效网卡不能中断其他网卡的发现。
		network := interfaceNetwork{flags: iface.Flags}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil {
				network.prefixes = append(network.prefixes, prefix)
			}
		}
		networks = append(networks, network)
	}
	return broadcastTargets(networks, port), nil
}

func eligibleInterface(flags net.Flags) bool {
	return flags&net.FlagUp != 0 && flags&net.FlagBroadcast != 0 && flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
}

func broadcastTargets(networks []interfaceNetwork, port uint16) []scanTarget {
	seen := make(map[scanTarget]struct{})
	for _, network := range networks {
		if !eligibleInterface(network.flags) {
			continue
		}
		for _, prefix := range network.prefixes {
			ip := prefix.Addr()
			if !ip.Is4() || !IsLAN(ip) || ip.IsLoopback() || prefix.Bits() < 1 || prefix.Bits() > 30 {
				continue
			}
			raw := ip.As4()
			value := binary.BigEndian.Uint32(raw[:]) | (^uint32(0) >> prefix.Bits())
			var broadcast [4]byte
			binary.BigEndian.PutUint32(broadcast[:], value)
			destination := netip.AddrFrom4(broadcast)
			if ip == prefix.Masked().Addr() || ip == destination || !IsLAN(destination) {
				continue
			}
			seen[scanTarget{local: ip, remote: netip.AddrPortFrom(destination, port), broadcast: true}] = struct{}{}
		}
	}
	targets := make([]scanTarget, 0, len(seen))
	for target := range seen {
		targets = append(targets, target)
	}
	slices.SortFunc(targets, func(a, b scanTarget) int { return a.local.Compare(b.local) })
	return targets
}
