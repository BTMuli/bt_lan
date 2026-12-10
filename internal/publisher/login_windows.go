//go:build windows

package publisher

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/BTMuli/bt_lan/internal/invite"
)

func Login(host, share string, c invite.Credential) error {
	remote, err := syscall.UTF16PtrFromString("\\\\" + host + "\\" + share)
	if err != nil {
		return err
	}
	user, err := syscall.UTF16PtrFromString(c.User)
	if err != nil {
		return err
	}
	password, err := syscall.UTF16FromString(c.Password)
	if err != nil {
		return err
	}
	defer clear(password)
	type networkResource struct {
		Scope, Type, DisplayType, Usage  uint32
		Local, Remote, Comment, Provider *uint16
	}
	resource := networkResource{Type: 1, Remote: remote}
	connect := syscall.NewLazyDLL("mpr.dll").NewProc("WNetAddConnection2W")
	status, _, _ := connect.Call(uintptr(unsafe.Pointer(&resource)), uintptr(unsafe.Pointer(&password[0])), uintptr(unsafe.Pointer(user)), 4)
	runtime.KeepAlive(resource)
	runtime.KeepAlive(password)
	runtime.KeepAlive(user)
	// A different credential may already be connected to the same host. Never
	// disconnect the existing user's mounts (they may have downloads in flight).
	if status == 1219 {
		return fmt.Errorf("系统已用另一个账户连接该设备，请先在系统中处理现有 SMB 连接")
	}
	if status != 0 {
		return fmt.Errorf("系统 SMB 登录失败 (%d)", status)
	}
	return nil
}
