package main

import (
	"bufio"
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
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
	"github.com/BTMuli/bt_lan/internal/fileshare"
	"github.com/BTMuli/bt_lan/internal/publisher"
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
	return runWithSetup(ctx, args, in, out, diagnostics, publisher.Ensure)
}

type setupPublisher func(context.Context, publisher.Config, bool, func(string)) error

func runWithSetup(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer, setup setupPublisher) error {
	if len(args) == 0 {
		return errors.New("usage: bt_lan serve|discover|connect [options]")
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
		dir := fs.String("directory", "", "absolute local directory to share")
		share := fs.String("share", "", "system SMB share name")
		mode := fs.String("mode", "ro", "SMB share access: ro or rw")
		deviceID := fs.String("device-id", stableID(host), "32-character hexadecimal device ID")
		shareID := fs.String("share-id", "", "32-character hexadecimal share ID")
		parentStdin := fs.Bool("parent-stdin", false, "stop when the parent closes stdin")
		configure := fs.Bool("configure", false, "request administrator authorization if system SMB sharing needs setup")
		transport := fs.String("transport", "app", "sharing transport: app or smb")
		apiPort := fs.Int("api-port", fileshare.DefaultPort, "application file transport TCP port")
		execute = func() error {
			if (*transport != "app" && *transport != "smb") || *apiPort < 1 || *apiPort > 65535 {
				return errors.New("invalid sharing transport or API port")
			}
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
			d := discovery.Advertisement{DeviceID: *deviceID, DeviceName: *name, ShareID: id, ShareName: *share, Mode: *mode, Transport: "smb"}
			if !d.Valid() {
				return errors.New("invalid device, share name, identity, or access mode")
			}
			ip, err := netip.ParseAddr(*bind)
			if err != nil || (!discovery.IsLAN(ip) && ip != netip.IPv4Unspecified()) {
				return errors.New("listen requires a LAN IPv4 address or 0.0.0.0")
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			if *parentStdin {
				go func() {
					_, _ = io.Copy(io.Discard, in)
					cancel()
				}()
			}
			encoder := json.NewEncoder(out)
			err = setup(ctx, publisher.Config{Directory: *dir, ShareName: *share, Mode: *mode, Port: *port, Transport: *transport, APIPort: *apiPort}, *configure, func(stage string) {
				_ = encoder.Encode(map[string]any{"event": "status", "stage": stage})
			})
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			var fileServer *fileshare.Server
			fileResult := make(chan error, 1)
			if *transport == "app" {
				fileServer, err = fileshare.New(fileshare.Config{Directory: *dir, DeviceID: d.DeviceID, ShareID: d.ShareID, Writable: *mode == "rw"})
				if err != nil {
					return err
				}
				defer fileServer.Close()
				listener, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), fmt.Sprint(*apiPort)))
				if err != nil {
					return err
				}
				d.Transport, d.APIPort, d.Fingerprint = "app", *apiPort, fileServer.Fingerprint
				go func() { fileResult <- fileServer.Serve(ctx, listener); cancel() }()
			}
			socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(*port))))
			if err != nil {
				return err
			}
			// 启动状态只输出给本机调用方，不把本地目录广播出去。
			ready := map[string]any{"event": "ready", "port": *port, "transport": *transport, "pairingCode": "", "account": ""}
			if *transport == "smb" {
				account, err := user.Current()
				if err != nil {
					return err
				}
				ready["account"] = account.Username
			}
			if fileServer != nil {
				ready["pairingCode"] = fileServer.Code
			}
			if err := json.NewEncoder(out).Encode(ready); err != nil {
				_ = socket.Close()
				return err
			}
			err = discovery.Serve(ctx, socket, d)
			cancel()
			if fileServer != nil {
				if fileErr := <-fileResult; fileErr != nil {
					return fileErr
				}
			}
			return err
		}
	case "connect":
		host := fs.String("host", "", "sender IPv4 address")
		remotePort := fs.Int("api-port", fileshare.DefaultPort, "sender application TCP port")
		fingerprint := fs.String("fingerprint", "", "sender certificate fingerprint")
		device := fs.String("device-id", "", "sender device ID")
		share := fs.String("share-id", "", "sender share ID")
		execute = func() error {
			address, err := netip.ParseAddr(*host)
			if err != nil || !discovery.IsLAN(address) {
				return errors.New("invalid sender address")
			}
			if *remotePort < 1 || *remotePort > 65535 || len(*fingerprint) != 64 {
				return errors.New("invalid sender connection metadata")
			}
			reader := bufio.NewReader(in)
			line, err := reader.ReadSlice('\n')
			if err != nil || len(line) > 4096 {
				return errors.New("missing pairing input")
			}
			var input struct {
				Code     string `json:"code"`
				ClientID string `json:"clientId"`
			}
			if err := json.Unmarshal([]byte(line), &input); err != nil {
				return err
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			go func() { _, _ = io.Copy(io.Discard, reader); cancel() }()
			pairCtx, stop := context.WithTimeout(ctx, 20*time.Second)
			client, err := fileshare.Connect(pairCtx, fileshare.ConnectConfig{Host: *host, Port: *remotePort, Fingerprint: *fingerprint, DeviceID: *device, ShareID: *share, ClientID: input.ClientID, Code: input.Code})
			stop()
			if err != nil {
				return err
			}
			defer client.Close()
			return client.Gateway(ctx, func(base string) {
				_ = json.NewEncoder(out).Encode(map[string]any{"event": "connected", "baseUrl": base})
			})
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
		return fmt.Errorf("unknown command %q; expected serve, discover or connect", args[0])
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
