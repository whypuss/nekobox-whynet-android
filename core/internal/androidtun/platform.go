// SPDX-License-Identifier: GPL-3.0-or-later
package androidtun

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

var (
	tunMu sync.Mutex
	tunFD = -1
)

// SetTunFD stores the latest Android VpnService TUN file descriptor (closing any previous copy).
func SetTunFD(fd int) {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunFD >= 0 && tunFD != fd {
		_ = syscall.Close(tunFD)
	}
	tunFD = fd
}

// ClearTunFD closes and clears any stored TUN file descriptor.
func ClearTunFD() {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunFD >= 0 {
		_ = syscall.Close(tunFD)
		tunFD = -1
	}
}

// HasTunFD reports whether an Android VpnService TUN fd is currently held.
func HasTunFD() bool {
	tunMu.Lock()
	defer tunMu.Unlock()
	return tunFD >= 0
}

// StartTunSocketServer listens on a filesystem Unix socket and accepts SCM_RIGHTS
// TUN file descriptors passed from Android's NekoboxVpnService via LocalSocket.
func StartTunSocketServer(sockPath string) error {
	if sockPath == "" {
		return nil
	}
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0o600)

	go func() {
		defer ln.Close()
		buf := make([]byte, 16)
		oob := make([]byte, syscall.CmsgSpace(4))
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			n, oobn, _, _, rerr := conn.ReadMsgUnix(buf, oob)
			if rerr == nil && oobn > 0 {
				if msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn]); perr == nil {
					for _, m := range msgs {
						if fds, uerr := syscall.ParseUnixRights(&m); uerr == nil && len(fds) > 0 {
							SetTunFD(fds[0])
							log.Printf("[androidtun] received VpnService TUN fd=%d (cmd=%d)", fds[0], buf[0])
							_, _ = conn.Write([]byte("OK"))
						}
					}
				}
			} else if rerr == nil && n > 0 && buf[0] == 0 {
				ClearTunFD()
				_, _ = conn.Write([]byte("OK"))
			}
			_ = conn.Close()
		}
	}()
	return nil
}

// Platform implements sing-box's adapter.PlatformInterface for Android VpnService.
type Platform struct {
	mu           sync.Mutex
	myTunAddress []netip.Addr
}

func NewPlatform() *Platform {
	return &Platform{}
}

func (p *Platform) Initialize(_ adapter.NetworkManager) error { return nil }

func (p *Platform) UsePlatformAutoDetectInterfaceControl() bool { return true }

// AutoDetectInterfaceControl is a no-op because NekoboxVpnService calls
// VpnService.Builder.addDisallowedApplication(packageName), exempting all
// sockets created by libnekobox_core.so from the Android VPN routing table.
func (p *Platform) AutoDetectInterfaceControl(_ int) error { return nil }

func (p *Platform) UsePlatformInterface() bool { return HasTunFD() }

func (p *Platform) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	tunMu.Lock()
	fd := tunFD
	tunMu.Unlock()
	if fd < 0 {
		return nil, errors.New("android VpnService TUN fd is not ready")
	}
	dupFd, err := syscall.Dup(fd)
	if err != nil {
		return nil, err
	}
	options.FileDescriptor = dupFd
	options.Name = "tun0"
	options.AutoRoute = false
	options.StrictRoute = false
	options.GSO = false

	var addrs []netip.Addr
	for _, pref := range options.Inet4Address {
		addrs = append(addrs, pref.Addr())
	}
	for _, pref := range options.Inet6Address {
		addrs = append(addrs, pref.Addr())
	}
	p.mu.Lock()
	p.myTunAddress = addrs
	p.mu.Unlock()

	return tun.New(*options)
}

func (p *Platform) ProcessPlatformOptions(_ option.TunPlatformOptions) error { return nil }

func (p *Platform) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (p *Platform) CreateDefaultInterfaceMonitor(_ logger.Logger) tun.DefaultInterfaceMonitor {
	return &noopInterfaceMonitor{}
}

func (p *Platform) UsePlatformNetworkInterfaces() bool { return false }

func (p *Platform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return nil, os.ErrInvalid
}

func (p *Platform) UnderNetworkExtension() bool                { return false }
func (p *Platform) NetworkExtensionIncludeAllNetworks() bool   { return false }
func (p *Platform) ClearDNSCache()                             {}
func (p *Platform) RequestPermissionForWIFIState() error       { return nil }
func (p *Platform) UsePlatformWIFIMonitor() bool               { return false }
func (p *Platform) ReadWIFIState(_ context.Context) adapter.WIFIState { return adapter.WIFIState{} }
func (p *Platform) UsePlatformConnectionOwnerFinder() bool     { return false }
func (p *Platform) FindConnectionOwner(_ *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}
func (p *Platform) UsePlatformNotification() bool                            { return false }
func (p *Platform) SendNotification(_ *adapter.Notification) error           { return nil }
func (p *Platform) CancelNotification(_ string, _ int32) error               { return nil }
func (p *Platform) MyInterfaceAddress() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.myTunAddress
}
func (p *Platform) UsePlatformNeighborResolver() bool                             { return false }
func (p *Platform) StartNeighborMonitor(_ adapter.NeighborUpdateListener) error   { return nil }
func (p *Platform) CloseNeighborMonitor(_ adapter.NeighborUpdateListener) error   { return nil }
func (p *Platform) UsePlatformShell() bool                                        { return false }
func (p *Platform) CheckPlatformShell() error                                     { return nil }
func (p *Platform) OpenShellSession(_ *adapter.PlatformUser, _ string, _ []string, _ string, _ int32, _ int32) (adapter.ShellSession, error) {
	return nil, os.ErrInvalid
}
func (p *Platform) LookupUser(_ string) (*adapter.PlatformUser, error) { return nil, os.ErrInvalid }
func (p *Platform) LookupSFTPServer() (string, error)                  { return "", os.ErrInvalid }
func (p *Platform) ReadSystemSSHHostKey() ([]byte, error)              { return nil, os.ErrInvalid }
func (p *Platform) TailscaleHostname() string                          { return "" }
func (p *Platform) UsePlatformBridge() bool                            { return false }
func (p *Platform) CreateBridge(_ adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, os.ErrInvalid
}

type noopInterfaceMonitor struct{}

func (m *noopInterfaceMonitor) Start() error                     { return nil }
func (m *noopInterfaceMonitor) Close() error                     { return nil }
func (m *noopInterfaceMonitor) DefaultInterface() *control.Interface { return nil }
func (m *noopInterfaceMonitor) OverrideAndroidVPN() bool         { return false }
func (m *noopInterfaceMonitor) AndroidVPNEnabled() bool          { return HasTunFD() }
func (m *noopInterfaceMonitor) RegisterCallback(_ tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}
func (m *noopInterfaceMonitor) UnregisterCallback(_ *list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (m *noopInterfaceMonitor) RegisterMyInterface(_ string) {}
func (m *noopInterfaceMonitor) MyInterfaces() []string       { return []string{"tun0"} }
