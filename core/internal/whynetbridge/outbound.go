// SPDX-License-Identifier: GPL-3.0-or-later
package whynetbridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const Type = "whynet"

type Options struct {
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	Token      string `json:"token"`
	Mode       string `json:"mode,omitempty"`
	SNI        string `json:"sni,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	UpMbps     uint32 `json:"up_mbps,omitempty"`
	DownMbps   uint32 `json:"down_mbps,omitempty"`
	option.DialerOptions
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, newOutbound)
}

type whynetOutbound struct {
	outbound.Adapter
	opts Options

	mu     sync.Mutex
	client *hybridClient
	closed bool
}

func newOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts Options) (adapter.Outbound, error) {
	if opts.Server == "" || opts.ServerPort == 0 {
		return nil, errors.New("whynet outbound requires server and server_port")
	}
	if opts.Token == "" {
		return nil, errors.New("whynet outbound requires token")
	}
	return &whynetOutbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, opts.DialerOptions),
		opts:    opts,
	}, nil
}

func (o *whynetOutbound) ensureClient(ctx context.Context) (*hybridClient, error) {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil, net.ErrClosed
	}
	if o.client != nil && o.client.hasHealthyLane() {
		c := o.client
		o.mu.Unlock()
		return c, nil
	}
	if o.client != nil {
		_ = o.client.close()
		o.client = nil
	}
	cli, err := newHybridClient(o.opts)
	if err != nil {
		o.mu.Unlock()
		return nil, err
	}
	o.mu.Unlock()

	if err := cli.connect(ctx); err != nil {
		_ = cli.close()
		return nil, err
	}

	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		_ = cli.close()
		return nil, net.ErrClosed
	}
	if o.client != nil {
		_ = o.client.close()
	}
	o.client = cli
	o.mu.Unlock()
	return cli, nil
}

func (o *whynetOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		cli, err := o.ensureClient(ctx)
		if err != nil {
			return nil, err
		}
		return cli.openTCP(ctx, destination.String())
	default:
		return nil, fmt.Errorf("whynet DialContext unsupported network: %s", network)
	}
}

func (o *whynetOutbound) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	cli, err := o.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	return cli.listenUDP(), nil
}

func (o *whynetOutbound) Close() error {
	o.mu.Lock()
	o.closed = true
	c := o.client
	o.client = nil
	o.mu.Unlock()
	if c != nil {
		return c.close()
	}
	return nil
}
