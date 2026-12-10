package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestCLIValidation(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{
		{"discover", "--host", "8.8.8.8"},
		{"discover", "--port", "0"},
		{"discover", "--timeout", "10s"},
		{"serve", "--directory", "relative", "--share", "Anime"},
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
	_ = shutdown.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var out bytes.Buffer
	err = run(ctx, []string{"serve", "--listen", "127.0.0.1", "--port", port, "--directory", t.TempDir(), "--share", "Anime", "--parent-stdin"}, input, &out, &out)
	if err != nil || !bytes.Contains(out.Bytes(), []byte("ready")) || ctx.Err() != nil {
		t.Fatalf("expected prompt shutdown: output=%s err=%v context=%v", out.String(), err, ctx.Err())
	}
}
