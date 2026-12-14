//go:build !with_quic

package main

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/dns"
)

func registerQUIC(*outbound.Registry, *dns.TransportRegistry) {}
