package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/BTMuli/bt_lan/internal/publisher"
)

func TestCLIValidation(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{
		{"discover", "--host", "8.8.8.8"},
		{"discover", "--port", "0"},
		{"discover", "--timeout", "10s"},
		{"connect", "--host", "127.0.0.1"},
		{"serve", "--transport", "app"},
		{"serve", "--directory", "relative", "--share", "Anime"},
		{"close-share", "--directory", "relative", "--share", "Anime"},
		{"share-status", "--directory", t.TempDir(), "--share", "A/B"},
	} {
		if err := run(context.Background(), args, nil, &out, &out); err == nil {
			t.Errorf("accepted invalid CLI arguments %q", args)
		}
	}
}

func TestServeStopsWhenParentClosesStdin(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port)
	_ = socket.Close()
	input, shutdown := io.Pipe()
	defer input.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var out readyWriter
	out.ready = func() { _ = shutdown.Close() }
	err = runWithSetup(ctx, []string{"serve", "--listen", "127.0.0.1", "--port", port, "--directory", t.TempDir(), "--share", "Anime", "--parent-stdin"}, input, &out, &out,
		func(context.Context, publisher.Config, bool, func(string)) error { return nil })
	if err != nil || !bytes.Contains(out.Bytes(), []byte("ready")) || ctx.Err() != nil {
		t.Fatalf("expected prompt shutdown: output=%s err=%v context=%v", out.String(), err, ctx.Err())
	}
}

type readyWriter struct {
	bytes.Buffer
	ready func()
}

func (w *readyWriter) Write(data []byte) (int, error) {
	n, err := w.Buffer.Write(data)
	if bytes.Contains(data, []byte(`"event":"ready"`)) {
		w.ready()
	}
	return n, err
}

func TestSetupFailureNeverAnnouncesReady(t *testing.T) {
	var output bytes.Buffer
	err := runWithSetup(context.Background(), []string{"serve", "--configure", "--directory", t.TempDir(), "--share", "Anime", "--mode", "rw"}, nil, &output, &output,
		func(ctx context.Context, cfg publisher.Config, configure bool, progress func(string)) error {
			if !configure || cfg.Mode != "rw" || cfg.ShareName != "Anime" {
				t.Fatal("setup lost publisher configuration")
			}
			progress("authorizing")
			return context.Canceled
		})
	if err == nil || bytes.Contains(output.Bytes(), []byte(`"event":"ready"`)) {
		t.Fatalf("failed setup was announced: %s %v", output.String(), err)
	}
	if !bytes.Contains(output.Bytes(), []byte(`"stage":"authorizing"`)) {
		t.Fatal("missing setup progress")
	}
}
