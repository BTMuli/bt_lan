package publisher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/BTMuli/bt_lan/internal/discovery"
)

// SystemShare checks the specific directory export, independently of discovery,
// firewall configuration, and whether the current user can log in.
func SystemShare(ctx context.Context, directory, name string, closeShare bool) (bool, error) {
	if !filepath.IsAbs(directory) || !discovery.ValidShareName(name) {
		return false, errors.New("无效的共享目录或共享名")
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return false, err
	}
	cfg := Config{Directory: resolved, ShareName: name, ParentPID: os.Getpid()}
	m := manager{run: runCommand, platform: runtime.GOOS}
	return m.systemShare(ctx, cfg, closeShare)
}

type shareState struct {
	record string
	shared bool
}

func (m manager) readSystemShare(ctx context.Context, cfg Config) (shareState, error) {
	switch m.platform {
	case "darwin":
		state, err := m.macShareState(ctx, cfg)
		return state.shareState, err
	case "windows":
		data, err := m.ps(ctx, windowsPayload(cfg, "status", ""))
		if err != nil {
			return shareState{}, err
		}
		var response struct {
			Shared *bool  `json:"shared"`
			Error  string `json:"error"`
		}
		if err := json.Unmarshal(data, &response); err != nil {
			return shareState{}, err
		}
		if response.Error != "" {
			return shareState{}, errors.New(response.Error)
		}
		if response.Shared == nil {
			return shareState{}, errors.New("无法确认 Windows SMB 共享状态")
		}
		return shareState{shared: *response.Shared}, nil
	default:
		return shareState{}, errors.New("当前平台不支持系统 SMB 共享")
	}
}

func (m manager) systemShare(ctx context.Context, cfg Config, closeShare bool) (bool, error) {
	state, err := m.readSystemShare(ctx, cfg)
	if err != nil || !state.shared || !closeShare {
		return state.shared, err
	}
	if m.platform == "windows" {
		err = m.elevateWindows(ctx, cfg, "close")
	} else {
		command := "set -eu\nkill -0 " + strconv.Itoa(cfg.ParentPID) +
			"\n/usr/sbin/sharing -e " + shellQuote(state.record) + " -s 000"
		_, err = m.run(ctx, "/usr/bin/osascript", "-e", "do shell script "+appleQuote(command)+" with administrator privileges")
	}
	if err != nil {
		return false, fmt.Errorf("关闭 SMB 共享失败：%w", err)
	}
	state, err = m.readSystemShare(ctx, cfg)
	if err == nil && state.shared {
		err = errors.New("系统仍在共享此目录，请检查系统共享设置")
	}
	return state.shared, err
}
