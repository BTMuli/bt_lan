// Package publisher prepares and verifies system SMB sharing before discovery.
package publisher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/BTMuli/bt_lan/internal/discovery"
)

type Config struct {
	Directory  string `json:"directory"`
	ShareName  string `json:"shareName"`
	Mode       string `json:"mode"`
	Port       int    `json:"port"`
	Executable string `json:"executable"`
	Account    string `json:"account,omitempty"`
	ParentPID  int    `json:"parentPID"`
	Transport  string `json:"transport"`
	APIPort    int    `json:"apiPort"`
}

type runner func(context.Context, string, ...string) ([]byte, error)
type manager struct {
	run      runner
	platform string
	probe    func(context.Context) error
}

// Ensure never reports success before both system settings and TCP 445 are ready.
// configure is an explicit opt-in to displaying an OS administrator prompt.
func Ensure(ctx context.Context, cfg Config, configure bool, progress func(string)) error {
	if err := validate(cfg); err != nil {
		return err
	}
	var err error
	cfg.Directory, err = filepath.EvalSymlinks(cfg.Directory)
	if err != nil {
		return err
	}
	cfg.Executable, err = os.Executable()
	if err != nil {
		return err
	}
	cfg.Executable, err = filepath.EvalSymlinks(cfg.Executable)
	if err != nil {
		return err
	}
	cfg.ParentPID = os.Getpid()
	// Check the caller's access, never grant blanket filesystem permissions.
	entries, err := os.Open(cfg.Directory)
	if err != nil {
		return fmt.Errorf("无法读取共享目录：%w", err)
	}
	_, err = entries.Readdirnames(1)
	_ = entries.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if cfg.Mode == "rw" {
		f, err := os.CreateTemp(cfg.Directory, ".bt-lan-write-check-")
		if err != nil {
			return fmt.Errorf("当前账户无法写入共享目录：%w", err)
		}
		name := f.Name()
		_ = f.Close()
		if err := os.Remove(name); err != nil {
			return err
		}
	}
	m := manager{run: runCommand, platform: runtime.GOOS, probe: probeSMB}
	return m.ensure(ctx, cfg, configure, progress)
}

func validate(cfg Config) error {
	if cfg.Transport != "smb" && cfg.Transport != "app" {
		return errors.New("无效的共享方式")
	}
	if cfg.Transport == "app" && (cfg.APIPort < 1 || cfg.APIPort > 65535) {
		return errors.New("无效的应用共享端口")
	}
	d := discovery.Advertisement{DeviceID: strings.Repeat("a", 32), DeviceName: "host", ShareID: strings.Repeat("b", 32), ShareName: cfg.ShareName, Mode: cfg.Mode, Transport: "smb"}
	if !d.Valid() || !filepath.IsAbs(cfg.Directory) || cfg.Port < 1 || cfg.Port > 65535 {
		return errors.New("无效的共享目录、共享名、读写模式或发现端口")
	}
	info, err := os.Stat(cfg.Directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("共享路径必须是目录")
	}
	return nil
}

func (m manager) ensure(ctx context.Context, cfg Config, configure bool, progress func(string)) error {
	if progress == nil {
		progress = func(string) {}
	}
	progress("checking")
	switch m.platform {
	case "windows":
		return m.windows(ctx, cfg, configure, progress)
	case "darwin":
		if cfg.Transport == "app" {
			return m.appMac(ctx, cfg, configure, progress)
		}
		return m.mac(ctx, cfg, configure, progress)
	default:
		return errors.New("当前平台不支持系统 SMB 共享配置")
	}
}

func probeSMB(ctx context.Context) error {
	timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(timeout, "tcp4", "127.0.0.1:445")
		if err == nil {
			return connection.Close()
		}
		select {
		case <-timeout.Done():
			return errors.New("SMB 服务未监听 TCP 445，未开始发布")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func runCommand(ctx context.Context, file string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, file, args...)
	command.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	hideWindow(command)
	var output, diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &output, &diagnostics
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(file), err, strings.TrimSpace(diagnostics.String()))
	}
	return bytes.TrimPrefix(output.Bytes(), []byte{0xef, 0xbb, 0xbf}), nil
}
