package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
	"github.com/BTMuli/bt_lan/internal/publisher"
)

type eventsWriter struct{ events chan map[string]any }

func (w eventsWriter) Write(data []byte) (int, error) {
	var event map[string]any
	if json.Unmarshal(data, &event) == nil {
		w.events <- event
	}
	return len(data), nil
}
func nextEvent(t *testing.T, events <-chan map[string]any, name string) map[string]any {
	t.Helper()
	timeout := time.After(8 * time.Second)
	for {
		select {
		case event := <-events:
			if event["event"] == name {
				return event
			}
		case <-timeout:
			t.Fatalf("missing %s event", name)
			return nil
		}
	}
}

func TestApplicationCLIConnectAndBrowse(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	apiPort := tcp.Addr().(*net.TCPAddr).Port
	_ = tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	destination := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = udp.Close()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "episode.mkv"), []byte("video"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	senderIn, senderControl := io.Pipe()
	defer senderIn.Close()
	defer senderControl.Close()
	senderEvents := make(chan map[string]any, 8)
	senderDone := make(chan error, 1)
	go func() {
		senderDone <- runWithSetup(ctx, []string{"serve", "--transport", "app", "--listen", "127.0.0.1", "--port", strconv.Itoa(int(destination.Port())), "--api-port", strconv.Itoa(apiPort), "--directory", directory, "--share", "Anime", "--parent-stdin"}, senderIn, eventsWriter{senderEvents}, io.Discard, func(context.Context, publisher.Config, bool, func(string)) error { return nil })
	}()
	ready := nextEvent(t, senderEvents, "ready")
	scan, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	peers, err := discovery.Discover(scan, destination)
	stop()
	if err != nil || len(peers) != 1 || peers[0].Transport != "app" {
		t.Fatalf("application announcement missing: %+v %v", peers, err)
	}
	peer := peers[0]
	receiverIn, receiverControl := io.Pipe()
	defer receiverIn.Close()
	defer receiverControl.Close()
	receiverEvents := make(chan map[string]any, 2)
	receiverDone := make(chan error, 1)
	go func() {
		receiverDone <- run(ctx, []string{"connect", "--host", "127.0.0.1", "--api-port", strconv.Itoa(apiPort), "--fingerprint", peer.Fingerprint, "--device-id", peer.DeviceID, "--share-id", peer.ShareID}, receiverIn, eventsWriter{receiverEvents}, io.Discard)
	}()
	_ = json.NewEncoder(receiverControl).Encode(map[string]any{"code": ready["pairingCode"], "clientId": strings.Repeat("c", 32)})
	connected := nextEvent(t, receiverEvents, "connected")
	response, err := http.Get(connected["baseUrl"].(string) + "/files")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(data), "episode.mkv") {
		t.Fatalf("gateway browse failed: %d %s", response.StatusCode, data)
	}
	_ = receiverControl.Close()
	if err := <-receiverDone; err != nil {
		t.Fatal(err)
	}
	_ = senderControl.Close()
	if err := <-senderDone; err != nil {
		t.Fatal(err)
	}
}
