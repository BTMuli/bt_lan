package publisher

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

//go:embed windows_setup.ps1
var windowsScript string

type windowsState struct {
	Ready   bool   `json:"ready"`
	Account string `json:"account"`
	Error   string `json:"error"`
}

func powershellPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, `System32\WindowsPowerShell\v1.0\powershell.exe`)
}

func encodePowerShell(script string) string {
	units := utf16.Encode([]rune(script))
	data := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(data)
}

func (m manager) ps(ctx context.Context, script string) ([]byte, error) {
	return m.run(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encodePowerShell(script))
}

func windowsPayload(cfg Config, action, report string) string {
	data, _ := json.Marshal(struct {
		Config
		Action string `json:"action"`
		Report string `json:"report"`
	}{cfg, action, report})
	return "$request = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(data) + "')) | ConvertFrom-Json\n" + windowsScript
}

func (m manager) inspectWindows(ctx context.Context, cfg Config) (windowsState, error) {
	var state windowsState
	data, err := m.ps(ctx, windowsPayload(cfg, "inspect", ""))
	if err != nil {
		return state, err
	}
	var response struct {
		Ready   *bool  `json:"ready"`
		Account string `json:"account"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return state, fmt.Errorf("无效的 SMB 检查响应：%w", err)
	}
	if response.Error != "" {
		return state, errors.New(response.Error)
	}
	if response.Account == "" || response.Ready == nil {
		return state, errors.New("SMB 检查未返回完整的共享状态和当前 Windows 账户")
	}
	state.Ready, state.Account = *response.Ready, response.Account
	return state, nil
}

func (m manager) windows(ctx context.Context, cfg Config, configure bool, progress func(string)) error {
	state, err := m.inspectWindows(ctx, cfg)
	if err != nil {
		return err
	}
	cfg.Account = state.Account // UAC 使用其他管理员账户时，仍授权原始用户。
	if !state.Ready {
		if !configure {
			return errors.New("SMB 共享或防火墙尚未配置，请使用 --configure 完成系统授权")
		}
		progress("authorizing")
		if err := m.elevateWindows(ctx, cfg, "configure"); err != nil {
			return err
		}
	}
	progress("verifying")
	state, err = m.inspectWindows(ctx, cfg)
	if err != nil {
		return err
	}
	if !state.Ready {
		return errors.New("SMB 共享或防火墙配置未生效，未开始发布")
	}
	return m.probe(ctx)
}

func (m manager) elevateWindows(ctx context.Context, cfg Config, action string) error {
	dir, err := os.MkdirTemp("", "bt-lan-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	report := filepath.Join(dir, "result.json")
	encoded := encodePowerShell(windowsPayload(cfg, action, report))
	launcher := strings.ReplaceAll(`$ErrorActionPreference = 'Stop'
try {
 $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','ENCODED')
 exit $p.ExitCode
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1223 }`, "ENCODED", encoded)
	// 外层不再二次编码，避免超过 Windows 的 32767 字符命令行限制。
	if _, err = m.run(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", launcher); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		data, readErr := os.ReadFile(report)
		var failed windowsState
		if readErr == nil && json.Unmarshal(data, &failed) == nil && failed.Error != "" {
			return errors.New(failed.Error)
		}
		return fmt.Errorf("管理员授权已取消或 SMB 操作失败：%w", err)
	}
	return nil
}
