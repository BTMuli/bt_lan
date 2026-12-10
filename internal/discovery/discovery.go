// Package discovery 实现 bt_lan 的局域网发现，不提供文件访问或授权。
package discovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultPort = 45839
	protocol    = "bt_lan/2"
	packetSize  = 1024
	maxPeers    = 64
)

// Advertisement 仅包含可公开给同一局域网的共享信息，不携带路径或凭据。
type Advertisement struct {
	DeviceID    string `json:"deviceId"`
	DeviceName  string `json:"deviceName"`
	ShareID     string `json:"shareId"`
	ShareName   string `json:"shareName"`
	Mode        string `json:"mode"`
	Transport   string `json:"transport"`
	APIPort     int    `json:"apiPort"`
	Fingerprint string `json:"fingerprint"`
}

// Peer 是待用户确认的发现结果；地址取自 UDP 来源，不能作为认证依据。
type Peer struct {
	Advertisement
	Address netip.Addr `json:"address"`
}

type envelope struct {
	Protocol string         `json:"protocol"`
	Kind     string         `json:"kind"`
	Request  string         `json:"request"`
	Share    *Advertisement `json:"share,omitempty"`
}

// Valid 检查发布信息的长度、名称、ID 和读写提示。
func (a Advertisement) Valid() bool {
	if a.Transport != "smb" && a.Transport != "app" {
		return false
	}
	if a.Transport == "app" {
		if a.APIPort < 1 || a.APIPort > 65535 || len(a.Fingerprint) != 64 || a.Fingerprint != strings.ToLower(a.Fingerprint) {
			return false
		}
		if _, err := hex.DecodeString(a.Fingerprint); err != nil {
			return false
		}
	} else if a.APIPort != 0 || a.Fingerprint != "" {
		return false
	}
	return validID(a.DeviceID) && validName(a.DeviceName) &&
		validID(a.ShareID) && validName(a.ShareName) &&
		a.ShareName != "." && a.ShareName != ".." &&
		!strings.ContainsAny(a.ShareName, "\\/:*?\"<>|") &&
		(a.Mode == "ro" || a.Mode == "rw")
}

func validID(s string) bool {
	if len(s) != 32 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validName(s string) bool {
	return len(s) > 0 && len(s) <= 64 && utf8.ValidString(s) &&
		s == strings.TrimSpace(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

// IsLAN 只接受 IPv4 私网、链路本地和用于本机测试的回环地址。
func IsLAN(ip netip.Addr) bool {
	return ip.Is4() && (ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback())
}

func decodePacket(b []byte) (envelope, bool) {
	var e envelope
	if len(b) > packetSize || !utf8.Valid(b) || json.Unmarshal(b, &e) != nil {
		return e, false
	}
	if e.Protocol != protocol || !validID(e.Request) {
		return e, false
	}
	switch e.Kind {
	case "discover":
		return e, len(b) == packetSize && e.Share == nil
	case "share":
		return e, e.Share != nil && e.Share.Valid()
	default:
		return e, false
	}
}

// Serve 接管连接并在取消时关闭；它既不授予访问权限，也不更改 SMB。
func Serve(ctx context.Context, socket *net.UDPConn, share Advertisement) error {
	defer socket.Close()
	if !share.Valid() {
		return errors.New("invalid share metadata")
	}
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	var buf [packetSize + 1]byte
	for {
		n, from, err := socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var networkError *net.OpError
			if errors.As(err, &networkError) && networkError.Op == "read" &&
				isOversizeDatagram(networkError) {
				continue
			}
			return fmt.Errorf("read discovery request: %w", err)
		}
		if !IsLAN(from.Addr()) {
			continue
		}
		request, ok := decodePacket(buf[:n])
		if !ok || request.Kind != "discover" {
			continue
		}
		response, err := json.Marshal(envelope{
			Protocol: protocol, Kind: "share", Request: request.Request, Share: &share,
		})
		// 只应答请求，且回复不得大于请求，避免 UDP 流量放大。
		if err == nil && len(response) <= n {
			_, _ = socket.WriteToUDPAddrPort(response, from)
		}
	}
}

// Discover 在指定时间内收集本次请求的应答，不主动连接任何 SMB 共享。
func Discover(ctx context.Context, dest netip.AddrPort) ([]Peer, error) {
	addr := dest.Addr()
	if dest.Port() == 0 || (!IsLAN(addr) && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return nil, errors.New("expected a LAN IPv4 address and nonzero port")
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("discovery requires a deadline")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	targets := []scanTarget{{remote: dest}}
	if addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		var err error
		targets, err = systemBroadcastTargets(dest.Port())
		if err != nil {
			return nil, err
		}
		if len(targets) == 0 {
			return nil, errors.New("没有可用于自动发现的局域网 IPv4 网卡，请连接网络或填写发送端 IP 直接查找")
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	// 用随机请求编号排除旧应答；它不是身份凭据。
	request := hex.EncodeToString(nonce[:])
	msg, err := json.Marshal(envelope{Protocol: protocol, Kind: "discover", Request: request})
	if err != nil {
		return nil, err
	}
	packet := append(msg, bytes.Repeat([]byte{' '}, packetSize-len(msg))...)
	return collectDiscoveries(ctx, targets, func(ctx context.Context, target scanTarget) ([]Peer, error) {
		return discoverAt(ctx, target, packet, request)
	})
}

// 并发使用同一发现窗口，合并重复公告；一个出口失败不会丢弃其他出口的结果。
func collectDiscoveries(ctx context.Context, targets []scanTarget, scan func(context.Context, scanTarget) ([]Peer, error)) ([]Peer, error) {
	type result struct {
		peers []Peer
		err   error
	}
	results := make(chan result, len(targets))
	for _, target := range targets {
		go func(target scanTarget) { peers, err := scan(ctx, target); results <- result{peers, err} }(target)
	}
	peers := make(map[Peer]struct{})
	var failures []error
	for range targets {
		r := <-results
		if r.err != nil {
			failures = append(failures, r.err)
			continue
		}
		for _, peer := range r.peers {
			if len(peers) < maxPeers {
				peers[peer] = struct{}{}
			}
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	if len(failures) == len(targets) {
		return nil, fmt.Errorf("发现请求无法发送或接收，请检查网络连接、局域网权限、VPN 和路由；跨网段请填写发送端 IP：%w", errors.Join(failures...))
	}
	resultPeers := make([]Peer, 0, len(peers))
	for peer := range peers {
		resultPeers = append(resultPeers, peer)
	}
	slices.SortFunc(resultPeers, func(a, b Peer) int {
		return cmp.Or(cmp.Compare(a.DeviceName, b.DeviceName), a.Address.Compare(b.Address),
			cmp.Compare(a.ShareName, b.ShareName), cmp.Compare(a.DeviceID, b.DeviceID),
			cmp.Compare(a.ShareID, b.ShareID), cmp.Compare(a.Mode, b.Mode))
	})
	return resultPeers, nil
}

func discoverAt(ctx context.Context, target scanTarget, packet []byte, request string) ([]Peer, error) {
	local := &net.UDPAddr{}
	if target.local.IsValid() {
		local.IP = net.IP(target.local.AsSlice())
	}
	socket, err := net.ListenUDP("udp4", local)
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	if target.broadcast {
		if err := allowBroadcast(socket); err != nil {
			return nil, err
		}
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := socket.WriteToUDPAddrPort(packet, target.remote); err != nil {
		return nil, fmt.Errorf("send discovery request: %w", err)
	}
	peers := make(map[Peer]struct{})
	var buf [packetSize + 1]byte
	for len(peers) < maxPeers {
		n, from, err := socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, ctx.Err()
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				break
			}
			if isOversizeDatagram(err) {
				continue
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return nil, fmt.Errorf("receive discovery reply: %w", err)
		}
		if !IsLAN(from.Addr()) || from.Port() != target.remote.Port() ||
			(!target.broadcast && target.remote.Addr() != from.Addr()) {
			continue
		}
		reply, ok := decodePacket(buf[:n])
		if ok && reply.Kind == "share" && reply.Request == request {
			peers[Peer{Advertisement: *reply.Share, Address: from.Addr()}] = struct{}{}
		}
	}
	result := make([]Peer, 0, len(peers))
	for value := range peers {
		result = append(result, value)
	}
	return result, nil
}
