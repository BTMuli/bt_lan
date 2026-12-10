package publisher

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const macFirewall = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func (m manager) appFirewallMac(ctx context.Context, cfg Config) (bool, error) {
	data, err := m.run(ctx, macFirewall, "--getglobalstate")
	if err != nil {
		return false, err
	}
	match := regexp.MustCompile(`(?i)State\s*=\s*([012])`).FindSubmatch(data)
	if len(match) != 2 {
		return false, errors.New("无法识别 macOS 防火墙状态")
	}
	if string(match[1]) == "0" {
		return true, nil
	}
	data, err = m.run(ctx, macFirewall, "--getblockall")
	if err != nil {
		return false, err
	}
	if !strings.Contains(strings.ToLower(string(data)), "disabled") {
		return false, errors.New("macOS 防火墙阻止所有入站连接，请先在系统设置中处理")
	}
	data, err = m.run(ctx, macFirewall, "--getappblocked", cfg.Executable)
	value := strings.ToLower(string(data))
	return err == nil && (strings.Contains(value, "not blocked") || strings.Contains(value, "allowed")), nil
}
func (m manager) appMac(ctx context.Context, cfg Config, configure bool, progress func(string)) error {
	ready, err := m.appFirewallMac(ctx, cfg)
	if err != nil {
		return err
	}
	if !ready {
		if !configure {
			return errors.New("应用共享尚未获得入站访问授权")
		}
		progress("authorizing")
		script := "set -eu\nkill -0 " + strconv.Itoa(cfg.ParentPID) + "\n" + macFirewall + " --add " + shellQuote(cfg.Executable) + "\n" + macFirewall + " --unblockapp " + shellQuote(cfg.Executable)
		if _, err := m.run(ctx, "/usr/bin/osascript", "-e", "do shell script "+appleQuote(script)+" with administrator privileges"); err != nil {
			return err
		}
	}
	progress("verifying")
	ready, err = m.appFirewallMac(ctx, cfg)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("应用共享的防火墙配置未生效")
	}
	return nil
}

type macShare struct {
	Path     string `json:"path"`
	Name     string `json:"smb_name"`
	Shared   *int   `json:"smb_shared"`
	ReadOnly *int   `json:"smb_read_only"`
	Guest    *int   `json:"smb_guest_access"`
}
type macState struct {
	record        string
	shareReady    bool
	firewallReady bool
}

func selectMacShare(data []byte, cfg Config) (macState, error) {
	var shares map[string]macShare
	if err := json.Unmarshal(data, &shares); err != nil {
		return macState{}, fmt.Errorf("无法解析 macOS SMB 共享：%w", err)
	}
	state := macState{}
	for record, s := range shares {
		if !strings.EqualFold(s.Name, cfg.ShareName) {
			continue
		}
		if state.record != "" {
			return state, errors.New("系统中存在多个同名 SMB 共享，请先在系统设置中处理")
		}
		// macOS 可使用不同于 SMB 共享名的记录名，编辑时必须使用实际记录名。
		if filepath.Clean(s.Path) != filepath.Clean(cfg.Directory) {
			return state, errors.New("此 SMB 共享名已用于其他目录，请修改共享名")
		}
		if s.Shared == nil || s.ReadOnly == nil || s.Guest == nil {
			return state, errors.New("macOS 未返回完整的 SMB 共享状态")
		}
		state.record = record
		state.shareReady = *s.Shared == 1 && *s.Guest == 0 && (*s.ReadOnly == 0) == (cfg.Mode == "rw")
	}
	return state, nil
}

func (m manager) inspectMac(ctx context.Context, cfg Config) (macState, error) {
	data, err := m.run(ctx, "/usr/sbin/sharing", "-l", "-f", "json")
	if err != nil {
		return macState{}, err
	}
	state, err := selectMacShare(data, cfg)
	if err != nil {
		return state, err
	}
	data, err = m.run(ctx, macFirewall, "--getglobalstate")
	if err != nil {
		return state, err
	}
	match := regexp.MustCompile(`(?i)State\s*=\s*([012])`).FindSubmatch(data)
	if len(match) != 2 {
		return state, errors.New("无法识别 macOS 防火墙状态")
	}
	if string(match[1]) == "0" {
		state.firewallReady = true
		return state, nil
	}
	data, err = m.run(ctx, macFirewall, "--getblockall")
	if err != nil {
		return state, err
	}
	if !strings.Contains(strings.ToLower(string(data)), "disabled") {
		return state, errors.New("macOS 防火墙已设置为阻止所有入站连接，请在系统设置中关闭此选项后重试")
	}
	state.firewallReady = true
	for _, program := range []string{"/usr/sbin/smbd", cfg.Executable} {
		data, err = m.run(ctx, macFirewall, "--getappblocked", program)
		text := strings.ToLower(string(data))
		if err != nil || (!strings.Contains(text, "not blocked") && !strings.Contains(text, "allowed")) {
			state.firewallReady = false
		}
	}
	return state, nil
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
func appleQuote(value string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r").Replace(value) + "\""
}

func macConfigureScript(cfg Config, state macState) string {
	readOnly := "1"
	if cfg.Mode == "rw" {
		readOnly = "0"
	}
	var commands []string
	if !state.shareReady {
		command := "/usr/sbin/sharing "
		if state.record != "" {
			command += "-e " + shellQuote(state.record)
		} else {
			sum := sha256.Sum256([]byte(cfg.ShareName))
			record := fmt.Sprintf("BangumiToday-%x", sum[:8])
			command += "-a " + shellQuote(cfg.Directory) + " -n " + shellQuote(record)
		}
		command += " -S " + shellQuote(cfg.ShareName) + " -s 001 -g 000 -R " + readOnly
		commands = append(commands, command)
	}
	commands = append(commands,
		"/bin/launchctl enable system/com.apple.smbd",
		"if ! /bin/launchctl print system/com.apple.smbd >/dev/null 2>&1; then /bin/launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.smbd.plist; fi",
	)
	if !state.firewallReady {
		for _, program := range []string{"/usr/sbin/smbd", cfg.Executable} {
			commands = append(commands, macFirewall+" --add "+shellQuote(program), macFirewall+" --unblockapp "+shellQuote(program))
		}
	}
	return "set -eu\nkill -0 " + strconv.Itoa(cfg.ParentPID) + "\n" + strings.Join(commands, "\n")
}

func (m manager) mac(ctx context.Context, cfg Config, configure bool, progress func(string)) error {
	state, err := m.inspectMac(ctx, cfg)
	if err != nil {
		return err
	}
	// 检查服务监听；缺失时需系统授权加载 smbd。
	listenerReady := false
	if state.shareReady && state.firewallReady {
		listenerReady = m.probe(ctx) == nil
	}
	if !state.shareReady || !state.firewallReady || !listenerReady {
		if !configure {
			return errors.New("macOS SMB 共享、服务或防火墙尚未就绪，请使用 --configure 完成系统授权")
		}
		progress("authorizing")
		script := "do shell script " + appleQuote(macConfigureScript(cfg, state)) + " with administrator privileges"
		if _, err := m.run(ctx, "/usr/bin/osascript", "-e", script); err != nil {
			return fmt.Errorf("系统授权已取消或共享配置失败，未开始发布：%w", err)
		}
	}
	progress("verifying")
	state, err = m.inspectMac(ctx, cfg)
	if err != nil {
		return err
	}
	if !state.shareReady || !state.firewallReady {
		return errors.New("macOS SMB 或防火墙配置未生效，未开始发布")
	}
	if err := m.probe(ctx); err != nil {
		return err
	}
	// SMB 的 Windows 账户兼容开关可能需要用户在系统窗口中单独验证密码。
	account, err := user.Current()
	if err != nil {
		return err
	}
	data, err := m.run(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+account.Username, "AuthenticationAuthority")
	if err != nil || !regexp.MustCompile(`\bSMB-NT\b`).Match(data) {
		progress("accountRequired")
		if configure {
			_, _ = m.run(ctx, "/usr/bin/open", "x-apple.systempreferences:com.apple.Sharing-Settings.extension?FileSharing")
		}
		return errors.New("请在系统设置 → 通用 → 共享 → 文件共享 → 选项中启用当前账户的 Windows 文件共享，并在系统窗口验证账户密码后重新发布")
	}
	return nil
}
