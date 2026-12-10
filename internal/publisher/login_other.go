//go:build !windows

package publisher

import (
	"errors"

	"github.com/BTMuli/bt_lan/internal/invite"
)

func Login(host, share string, c invite.Credential) error {
	return errors.New("自动 SMB 登录目前只支持 Windows 接收端")
}
