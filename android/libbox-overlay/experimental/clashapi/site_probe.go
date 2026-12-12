package clashapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
)

var siteDomain = regexp.MustCompile("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{1,62}$")

func siteTarget(raw string) *url.URL {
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

func siteCandidate(group, node adapter.Outbound) bool {
	if group == nil || group.Type() != C.TypeSelector || node == nil || !slices.Contains(node.Network(), "tcp") {
		return false
	}
	g, ok := group.(adapter.OutboundGroup)
	if !ok || !slices.Contains(g.All(), node.Tag()) {
		return false
	}
	if _, nested := node.(adapter.OutboundGroup); nested {
		return false
	}
	switch node.Type() {
	case C.TypeDirect, C.TypeBlock, C.TypeDNS, C.TypeWireGuard, C.TypeTailscale:
		return false
	}
	return true
}

// An isolated HEAD avoids sing-box's /delay endpoint, which writes to shared
// URLTest history and can trigger a selector update. Never dial via a fallback.
func siteResponse(ctx context.Context, target *url.URL, node adapter.Outbound, roots *x509.CertPool) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.String(), nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "sb-easy-site-check/1.0")
	transport := http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return node.DialContext(ctx, "tcp", M.ParseSocksaddrHostPort(target.Host, 443))
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig:        &tls.Config{RootCAs: roots, Time: ntp.TimeFuncFromContext(ctx)},
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Mounted only under the runtime's existing authenticated loopback controller.
func siteProbe(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Group   string
			URL     string
			Timeout int
		}
		node, _ := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&input) != nil || input.Timeout < 500 || input.Timeout > 30000 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		group, _ := server.outbound.Outbound(input.Group)
		target := siteTarget(input.URL)
		if target == nil || !siteCandidate(group, node) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(input.Timeout)*time.Millisecond)
		defer cancel()
		status := siteResponse(ctx, target, node, adapter.RootPoolFromContext(server.ctx))
		if status == 0 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": status, "delay": max(1, time.Since(start).Milliseconds())})
	}
}
