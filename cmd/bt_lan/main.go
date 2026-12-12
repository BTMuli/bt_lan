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
	"runtime"
	"strings"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
	"github.com/BTMuli/bt_lan/internal/invite"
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
		return errors.New("usage: bt_lan serve|share-status|close-share|discover|invite|redeem|login [options]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	port := fs.Int("port", discovery.DefaultPort, "LAN discovery UDP port")
	var execute func() error
	switch args[0] {
	case "share-status", "close-share":
		dir := fs.String("directory", "", "absolute local directory of the SMB share")
		share := fs.String("share", "", "system SMB share name")
		execute = func() error {
			shared, err := publisher.SystemShare(ctx, *dir, *share, args[0] == "close-share")
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]bool{"shared": shared})
		}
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
		macAccount := fs.String("account", "", "existing macOS SMB account; defaults to the current account")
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
			d := discovery.Advertisement{DeviceID: *deviceID, DeviceName: *name, ShareID: id, ShareName: *share, Mode: *mode, SupportsInvitation: runtime.GOOS == "windows"}
			if !d.Valid() {
				return errors.New("invalid device, share name, identity, or access mode")
			}
			ip, err := netip.ParseAddr(*bind)
			if err != nil || (!discovery.IsLAN(ip) && ip != netip.IPv4Unspecified()) {
				return errors.New("listen requires a LAN IPv4 address or 0.0.0.0")
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			encoder := json.NewEncoder(out)
			if *parentStdin {
				go func() {
					_, _ = io.Copy(io.Discard, in)
					cancel()
				}()
			}
			if *macAccount != "" && runtime.GOOS != "darwin" {
				return errors.New("--account is only supported by macOS file sharing")
			}
			err = setup(ctx, publisher.Config{Directory: *dir, ShareName: *share, Mode: *mode, Port: *port, Account: *macAccount}, *configure, func(stage string) {
				_ = encoder.Encode(map[string]any{"event": "status", "stage": stage})
			})
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(*port))))
			if err != nil {
				return err
			}
			// 启动状态只输出给本机调用方，不把本地目录广播出去。
			accountName := *macAccount
			if accountName == "" {
				account, err := user.Current()
				if err != nil {
					_ = socket.Close()
					return err
				}
				accountName = account.Username
			}
			ready := map[string]any{"event": "ready", "port": *port, "account": accountName}
			if err := encoder.Encode(ready); err != nil {
				_ = socket.Close()
				return err
			}
			return discovery.Serve(ctx, socket, d)
		}
	case "provision-local":
		if len(args) != 2 {
			return errors.New("invalid local provisioning request")
		}
		return publisher.ProvisionLocal(ctx, args[1])
	case "invite":
		host := fs.String("host", "", "sender's local IPv4 address")
		directory := fs.String("directory", "", "already-published directory")
		share := fs.String("share", "", "SMB share name")
		mode := fs.String("mode", "ro", "SMB access")
		execute = func() error {
			if runtime.GOOS != "windows" {
				return errors.New("自动配置账号目前只支持 Windows 发送端")
			}
			addr, err := netip.ParseAddr(*host)
			if err != nil || !discovery.IsLAN(addr) || addr.IsLoopback() {
				return errors.New("请选择本机局域网 IPv4 地址")
			}
			ctx, stop := context.WithCancel(ctx)
			defer stop()
			go func() { _, _ = io.Copy(io.Discard, in); stop() }()
			listener, err := net.Listen("tcp4", net.JoinHostPort(*host, fmt.Sprint(invite.Port)))
			if err != nil {
				return err
			}
			defer listener.Close()
			cfg := publisher.Config{Directory: *directory, ShareName: *share, Mode: *mode, Port: *port, Invite: true}
			encoder := json.NewEncoder(out)
			if err := setup(ctx, cfg, true, func(stage string) {
				_ = encoder.Encode(map[string]string{"event": "status", "stage": stage})
			}); err != nil {
				return err
			}
			return invite.Serve(ctx, listener, *share, func(i invite.Invitation) error {
				i.Host = *host
				return encoder.Encode(map[string]string{"event": "invitation", "code": i.Code()})
			}, func(ctx context.Context) (invite.Credential, error) {
				_ = encoder.Encode(map[string]string{"event": "status", "stage": "authorizingAccount"})
				credential, err := publisher.Provision(ctx, cfg)
				if err != nil {
					_ = encoder.Encode(map[string]string{"event": "failed", "reason": err.Error()})
				}
				return credential, err
			})
		}
	case "redeem", "login":
		host := fs.String("host", "", "SMB server IPv4 address")
		share := fs.String("share", "", "SMB share name")
		execute = func() error {
			if runtime.GOOS != "windows" && (runtime.GOOS != "darwin" || args[0] != "redeem") {
				return errors.New("当前平台不支持此 SMB 授权命令")
			}
			addr, err := netip.ParseAddr(*host)
			if err != nil || !discovery.IsLAN(addr) || !discovery.ValidShareName(*share) {
				return errors.New("无效的 SMB 共享地址")
			}
			line, err := bufio.NewReaderSize(in, 4096).ReadSlice('\n')
			if err != nil {
				return errors.New("无效的 SMB 授权数据")
			}
			var credential invite.Credential
			if args[0] == "redeem" {
				redeemCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
				defer cancel()
				_, credential, err = invite.Redeem(redeemCtx, strings.TrimSpace(string(line)), fmt.Sprint(invite.Port), *host, *share)
			} else {
				err = json.Unmarshal(line, &credential)
			}
			if err != nil {
				return err
			}
			if credential.User == "" || credential.Password == "" || len(credential.User) > 128 || len(credential.Password) > 128 {
				return errors.New("无效的 SMB 账号")
			}
			if args[0] == "redeem" {
				// The app persists the credential before attempting the system
				// mount, so a temporary mount failure never burns the invite.
				return json.NewEncoder(out).Encode(credential)
			}
			return publisher.Login(*host, *share, credential)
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
		return fmt.Errorf("unknown command %q; expected serve, share-status, close-share, discover, invite, redeem or login", args[0])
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
