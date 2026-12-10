package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestBroadcastTargetsUseEachInterfaceSubnet(t *testing.T) {
	flags := net.FlagUp | net.FlagBroadcast
	targets := broadcastTargets([]interfaceNetwork{
		{flags: flags, prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.5.56/24"), netip.MustParsePrefix("192.168.5.56/24")}},
		{flags: flags, prefixes: []netip.Prefix{netip.MustParsePrefix("172.16.1.2/20"), netip.MustParsePrefix("10.1.2.3/8")}},
	}, DefaultPort)
	expected := map[string]string{"192.168.5.56": "192.168.5.255:45839", "172.16.1.2": "172.16.15.255:45839", "10.1.2.3": "10.255.255.255:45839"}
	if len(targets) != len(expected) {
		t.Fatalf("wrong targets: %+v", targets)
	}
	for _, target := range targets {
		if !target.broadcast || expected[target.local.String()] != target.remote.String() {
			t.Fatalf("wrong broadcast: %+v", target)
		}
	}
}

func TestBroadcastTargetsIgnoreIneligibleNetworks(t *testing.T) {
	flags := net.FlagUp | net.FlagBroadcast
	targets := broadcastTargets([]interfaceNetwork{
		{flags: net.FlagBroadcast, prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")}},
		{flags: flags | net.FlagLoopback, prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{flags: flags | net.FlagPointToPoint, prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/24")}},
		{flags: flags, prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/24"), netip.MustParsePrefix("fd00::1/64"), netip.MustParsePrefix("10.1.2.3/32"), netip.MustParsePrefix("10.1.2.2/31"), netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("192.168.1.255/24"), netip.MustParsePrefix("10.1.2.3/0")}},
	}, DefaultPort)
	if len(targets) != 0 {
		t.Fatalf("ineligible targets: %+v", targets)
	}
}

func TestFailedInterfacePreservesAndDeduplicatesOtherResults(t *testing.T) {
	targets := []scanTarget{{local: netip.MustParseAddr("192.168.1.2")}, {local: netip.MustParseAddr("192.168.5.56")}, {local: netip.MustParseAddr("10.1.2.3")}}
	peer := Peer{Advertisement: sample(), Address: netip.MustParseAddr("192.168.5.10")}
	peers, err := collectDiscoveries(context.Background(), targets, func(ctx context.Context, target scanTarget) ([]Peer, error) {
		if target == targets[0] {
			return nil, errors.New("no route to host")
		}
		return []Peer{peer}, nil
	})
	if err != nil || len(peers) != 1 || peers[0] != peer {
		t.Fatalf("lost result or duplicated peer: %+v %v", peers, err)
	}
}

func TestAllInterfacesFailWithGuidance(t *testing.T) {
	_, err := collectDiscoveries(context.Background(), []scanTarget{{}}, func(context.Context, scanTarget) ([]Peer, error) { return nil, errors.New("no route to host") })
	if err == nil || !strings.Contains(err.Error(), "发送端 IP") {
		t.Fatalf("missing guidance: %v", err)
	}
}
