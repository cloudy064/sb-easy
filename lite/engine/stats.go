package main

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Aggregate bytes only. Never retain requested domains, IPs or closed connections.
type counters struct{ up, down, live atomic.Int64 }
type lifetime struct {
	owner  *counters
	closed atomic.Bool
}

func (l *lifetime) finish() {
	if l.closed.CompareAndSwap(false, true) {
		l.owner.live.Add(-1)
	}
}

type stream struct {
	N.ExtendedConn
	lifetime
}

func (s *stream) Close() error            { s.finish(); return s.ExtendedConn.Close() }
func (s *stream) Upstream() any           { return s.ExtendedConn }
func (s *stream) ReaderReplaceable() bool { return true }
func (s *stream) WriterReplaceable() bool { return true }

type packet struct {
	N.PacketConn
	lifetime
}

func (p *packet) Close() error            { p.finish(); return p.PacketConn.Close() }
func (p *packet) Upstream() any           { return p.PacketConn }
func (p *packet) ReaderReplaceable() bool { return true }
func (p *packet) WriterReplaceable() bool { return true }
func (c *counters) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	c.live.Add(1)
	return &stream{bufio.NewInt64CounterConn(conn, []*atomic.Int64{&c.up}, []*atomic.Int64{&c.down}), lifetime{owner: c}}
}
func (c *counters) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	c.live.Add(1)
	return &packet{bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&c.up}, nil, []*atomic.Int64{&c.down}, nil), lifetime{owner: c}}
}
func (c *counters) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	c.live.Add(1)
	return &lifetime{owner: c}
}
func (l *lifetime) AttachFlow(tun.FlowHandle)     {}
func (l *lifetime) CountForward(n int)            { l.owner.up.Add(int64(n)) }
func (l *lifetime) CountReverse(n int)            { l.owner.down.Add(int64(n)) }
func (l *lifetime) FlowEstablished()              {}
func (l *lifetime) CloseFlow(tun.FlowCloseReason) { l.finish() }
