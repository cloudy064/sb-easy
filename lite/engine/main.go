// A deliberately small sing-box front end. Only the local C supervisor can
// request counters over the inherited socket. No management port or API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/redirect"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	SJSON "github.com/sagernet/sing/common/json"
	S "github.com/sagernet/sing/service"
)

func engineContext() context.Context {
	in, out, d := inbound.NewRegistry(), outbound.NewRegistry(), dns.NewTransportRegistry()
	mixed.RegisterInbound(in)
	tun.RegisterInbound(in)
	redirect.RegisterTProxy(in)
	direct.RegisterOutbound(out)
	block.RegisterOutbound(out)
	group.RegisterSelector(out)
	group.RegisterURLTest(out)
	socks.RegisterOutbound(out)
	http.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	shadowtls.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	anytls.RegisterOutbound(out)
	transport.RegisterTCP(d)
	transport.RegisterUDP(d)
	transport.RegisterTLS(d)
	transport.RegisterHTTPS(d)
	hosts.RegisterTransport(d)
	local.RegisterTransport(d)
	fakeip.RegisterTransport(d)
	registerQUIC(out, d)
	return box.Context(context.Background(), in, out, endpoint.NewRegistry(), d,
		service.NewRegistry(), certificate.NewRegistry())
}

func snapshot(b *box.Box, c *counters) map[string]any {
	egress := b.Outbound().Default()
	selected := ""
	for i := 0; i < 16 && egress != nil; i++ {
		selected = egress.Tag()
		g, ok := egress.(adapter.OutboundGroup)
		if !ok {
			break
		}
		next := g.Now()
		if next == "" {
			break
		}
		egress, _ = b.Outbound().Outbound(next)
	}
	return map[string]any{"version": C.Version, "up_total": c.up.Load(), "down_total": c.down.Load(),
		"conn_count": c.live.Load(), "node": selected}
}

func execute(args []string) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println("sing-box version", C.Version)
		return nil
	}
	if len(args) != 3 || (args[0] != "check" && args[0] != "run") || args[1] != "-c" {
		return errors.New("expected version, check -c FILE or run -c FILE")
	}
	contents, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(S.ExtendContext(engineContext()))
	defer cancel()
	options, err := SJSON.UnmarshalExtendedContext[option.Options](ctx, contents)
	if err != nil {
		return err
	}
	b, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	defer b.Close()
	if args[0] == "check" {
		return nil
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	c := new(counters)
	b.Router().AppendTracker(c)
	if err = b.Start(); err != nil {
		return err
	}
	// The cached rule sets must survive a reboot, but a cached selector must
	// never override the authoritative choice in the confirmed configuration.
	for _, o := range options.Outbounds {
		if spec, ok := o.Options.(*option.SelectorOutboundOptions); ok && spec.Default != "" {
			live, ok := b.Outbound().Outbound(o.Tag)
			selector, valid := live.(*group.Selector)
			if !ok || !valid || !selector.SelectOutbound(spec.Default) {
				return errors.New("selector unavailable")
			}
		}
	}
	if os.Getenv("SB_LITE_CONTROL") != "3" {
		<-signals
		return nil
	}
	channel := os.NewFile(3, "supervisor")
	if channel == nil {
		return errors.New("supervisor unavailable")
	}
	defer channel.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var cmd [1]byte
		for {
			report, err := json.Marshal(snapshot(b, c))
			if err != nil {
				return
			}
			if _, err = channel.Write(report); err != nil {
				return
			}
			if n, err := channel.Read(cmd[:]); err != nil || n != 1 || cmd[0] != 'S' {
				return
			}
		}
	}()
	select {
	case <-signals:
	case <-done:
	}
	return nil
}

func main() {
	if err := execute(os.Args[1:]); err != nil {
		if os.Getenv("SB_LITE_CONTROL") != "3" {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
