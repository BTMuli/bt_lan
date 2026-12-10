package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: bt_lan serve|discover [options]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	port := fs.Int("port", discovery.DefaultPort, "LAN discovery UDP port")
	var execute func() error
	switch args[0] {
	case "serve":
		host, _ := os.Hostname()
		name := fs.String("name", host, "friendly name shown on the LAN")
		bind := fs.String("listen", "0.0.0.0", "local IPv4 interface")
		dir := fs.String("directory", "", "existing absolute local SMB share directory")
		share := fs.String("share", "", "existing SMB share name")
		mode := fs.String("mode", "ro", "advertised capability: ro or rw")
		deviceID := fs.String("device-id", stableID(host), "32-character hexadecimal device ID")
		shareID := fs.String("share-id", "", "32-character hexadecimal share ID")
		parentStdin := fs.Bool("parent-stdin", false, "stop when the parent closes stdin")
		execute = func() error {
			if !filepath.IsAbs(*dir) {
				return errors.New("serve requires an absolute --directory")
			}
			info, err := os.Stat(*dir)
			if err != nil {
				return fmt.Errorf("check share directory: %w", err)
			}
			if !info.IsDir() {
				return errors.New("share path is not a directory")
			}
			id := *shareID
			if id == "" {
				id = stableID(*deviceID + ":" + strings.ToLower(*share))
			}
			d := discovery.Advertisement{DeviceID: *deviceID, DeviceName: *name, ShareID: id, ShareName: *share, Mode: *mode}
			if !d.Valid() {
				return errors.New("invalid device, share name, identity, or access mode")
			}
			ip, err := netip.ParseAddr(*bind)
			if err != nil || (!discovery.IsLAN(ip) && ip != netip.IPv4Unspecified()) {
				return errors.New("listen requires a LAN IPv4 address or 0.0.0.0")
			}
			socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(*port))))
			if err != nil {
				return err
			}
			// 启动状态只输出给本机调用方，不把本地目录广播出去。
			if err := json.NewEncoder(out).Encode(map[string]any{"event": "ready", "port": *port}); err != nil {
				_ = socket.Close()
				return err
			}
			if *parentStdin {
				// 由应用托管时，父进程退出会关闭管道，服务也随即停止发布。
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				go func() {
					_, _ = io.Copy(io.Discard, in)
					cancel()
				}()
			}
			return discovery.Serve(ctx, socket, d)
		}
	case "discover":
		target := fs.String("host", "255.255.255.255", "broadcast or a known LAN IPv4 address")
		timeout := fs.Duration("timeout", 900*time.Millisecond, "discovery window")
		execute = func() error {
			if *timeout <= 0 || *timeout > 5*time.Second {
				return errors.New("discovery timeout must be positive and at most 5s")
			}
			ip, err := netip.ParseAddr(*target)
			if err != nil {
				return errors.New("host requires a literal IPv4 address")
			}
			ctx, cancel := context.WithTimeout(ctx, *timeout)
			defer cancel()
			peers, err := discovery.Discover(ctx, netip.AddrPortFrom(ip, uint16(*port)))
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(peers)
		}
	default:
		return fmt.Errorf("unknown command %q; expected serve or discover", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *port < 1 || *port > 65535 || fs.NArg() != 0 {
		return errors.New("expected a valid UDP port and no trailing arguments")
	}
	return execute()
}

func stableID(value string) string {
	sum := sha256.Sum256([]byte("bt_lan:" + value))
	return hex.EncodeToString(sum[:16])
}
