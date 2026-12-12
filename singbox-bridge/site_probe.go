package main

import "C"

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	CBox "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

// Only a leaf proxy explicitly listed in the live group may send the HEAD.
// In particular never fall back to the default (possibly direct) dialer.
func candidate(manager adapter.OutboundManager, group, name string) adapter.Outbound {
	item, ok := manager.Outbound(group)
	if !ok || (item.Type() != CBox.TypeSelector && item.Type() != CBox.TypeURLTest) {
		return nil
	}
	g, ok := item.(adapter.OutboundGroup)
	if !ok || !slices.Contains(g.All(), name) {
		return nil
	}
	node, ok := manager.Outbound(name)
	if !ok {
		return nil
	}
	if _, nested := node.(adapter.OutboundGroup); nested {
		return nil
	}
	switch node.Type() {
	case CBox.TypeDirect, CBox.TypeBlock, CBox.TypeDNS, CBox.TypeWireGuard, CBox.TypeTailscale:
		return nil
	}
	return node
}

var siteDomain = regexp.MustCompile("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{1,62}$")

func probeTarget(raw string) *url.URL {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\\r\n\t") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Port() != "" && u.Port() != "443") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if len(host) > 253 || !siteDomain.MatchString(host) || strings.HasSuffix(u.Host, ":") {
		return nil
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return nil
		}
	}
	u.Host = host
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	return u
}

// Return an HTTP status even for access restrictions, without following
// redirects or reading response content. Negative values are local failures.
func siteResponse(ctx context.Context, u *url.URL, node adapter.Outbound, roots *x509.CertPool) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return -1
	}
	conn, err := node.DialContext(ctx, "tcp", M.ParseSocksaddrHostPort(u.Host, 443))
	if err == nil {
		defer conn.Close()
		transport := &http.Transport{
			DialContext:            func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 32 << 10,
			TLSClientConfig:        &tls.Config{RootCAs: roots},
		}
		req.Header.Set("User-Agent", "sb-easy-site-check/1.0")
		resp, roundTripErr := transport.RoundTrip(req)
		if roundTripErr == nil {
			resp.Body.Close()
			return resp.StatusCode
		}
		err = roundTripErr
	}
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return -4
	case errors.As(err, &cert):
		return -5
	case errors.As(err, &dns):
		return -6
	default:
		return -7
	}
}

// Bound both parallel network requests and occupied local UI worker threads.
var probeSlots = make(chan struct{}, 3)

func probeCandidate(raw, group, name string) (int, int64) {
	u := probeTarget(raw)
	if u == nil {
		return -1, 0
	}
	select {
	case probeSlots <- struct{}{}:
		defer func() { <-probeSlots }()
	default:
		return -3, 0
	}
	if !runtimeState.TryLock() {
		return -3, 0
	}
	if runtimeState.instance == nil {
		runtimeState.Unlock()
		return -2, 0
	}
	node := candidate(runtimeState.instance.Outbound(), group, name)
	if node == nil {
		runtimeState.Unlock()
		return -2, 0
	}
	if !slices.Contains(node.Network(), "tcp") {
		runtimeState.Unlock()
		return -8, 0
	}
	// Stop/reload cancels this generation and drains its borrows before Close.
	// Do not hold the lifecycle lock while waiting for a remote response.
	ctx, cancel := context.WithTimeout(runtimeState.ctx, 6*time.Second)
	runtimeState.probes.Add(1)
	runtimeState.Unlock()
	defer runtimeState.probes.Done()
	defer cancel()
	start := time.Now()
	code := siteResponse(ctx, u, node, adapter.RootPoolFromContext(ctx))
	return code, time.Since(start).Milliseconds()
}

//export SBEasyProbeCandidate
func SBEasyProbeCandidate(raw, group, name *C.char, elapsed *C.int) C.int {
	code, ms := probeCandidate(C.GoString(raw), C.GoString(group), C.GoString(name))
	*elapsed = C.int(ms)
	return C.int(code)
}
