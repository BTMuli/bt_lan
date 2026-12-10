package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func sample() Advertisement {
	return Advertisement{DeviceID: strings.Repeat("a", 32), DeviceName: "客厅电脑", ShareID: strings.Repeat("b", 32), ShareName: "番剧目录", Mode: "ro"}
}

func TestLoopbackDiscovery(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	dest := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	finished := make(chan error, 1)
	go func() { finished <- Serve(ctx, socket, sample()) }()
	scan, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	results, err := Discover(scan, dest)
	if err != nil || len(results) != 1 {
		t.Fatalf("discover: %v, %v", results, err)
	}
	if results[0].Advertisement != sample() || results[0].Address != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("discovered: %+v", results[0])
	}
	stop()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("sender failed to shut down")
	}
}

func TestPacketValidation(t *testing.T) {
	req := strings.Repeat("a", 32)
	query, _ := json.Marshal(envelope{Protocol: protocol, Kind: "discover", Request: req})
	if _, ok := decodePacket(query); ok {
		t.Fatal("accepted unpadded discovery query")
	}
	full := append(query, bytes.Repeat([]byte(" "), packetSize-len(query))...)
	if _, ok := decodePacket(full); !ok {
		t.Fatal("valid query rejected")
	}
	if _, ok := decodePacket(append(full, ' ')); ok {
		t.Fatal("accepted oversized packet")
	}
	for _, name := range []string{"..", "A/B", "A\\B", "a\nb", "a\u202eb"} {
		share := sample()
		share.ShareName = name
		packet, _ := json.Marshal(envelope{Protocol: protocol, Kind: "share", Request: req, Share: &share})
		if _, ok := decodePacket(packet); ok {
			t.Errorf("accepted invalid share name %q", name)
		}
	}
}

func TestRejectLegacyApplicationDiscovery(t *testing.T) {
	data := []byte("{\"protocol\":\"bt_lan/2\",\"kind\":\"share\",\"request\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"share\":{\"deviceId\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"deviceName\":\"sender\",\"shareId\":\"cccccccccccccccccccccccccccccccc\",\"shareName\":\"Anime\",\"mode\":\"rw\",\"transport\":\"app\",\"apiPort\":45840}}")
	if _, valid := decodePacket(data); valid {
		t.Fatal("legacy application share must not be interpreted as SMB")
	}
}
