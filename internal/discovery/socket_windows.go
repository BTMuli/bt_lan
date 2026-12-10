package discovery

import (
	"errors"
	"net"
	"syscall"
)

// 显式启用 UDP 广播，避免依赖平台默认 socket 选项。
func allowBroadcast(socket *net.UDPConn) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
	return errors.Join(err, optionErr)
}

func isOversizeDatagram(err error) bool {
	const wsaMsgSize = syscall.Errno(10040)
	return errors.Is(err, wsaMsgSize)
}
