package clashapi

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type mockSiteNode struct {
	adapter.Outbound
	candidate, protocol, peer string
}

func (n mockSiteNode) Type() string      { return n.protocol }
func (n mockSiteNode) Tag() string       { return n.candidate }
func (n mockSiteNode) Network() []string { return []string{"tcp"} }
func (n mockSiteNode) DialContext(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
	if target.String() != "example.com:443" {
		panic("unexpected target")
	}
	return (&net.Dialer{}).DialContext(ctx, network, n.peer)
}

type mockSiteGroup struct{ adapter.OutboundGroup }

func (g mockSiteGroup) Type() string  { return "selector" }
func (g mockSiteGroup) All() []string { return []string{"candidate", "direct"} }

func TestSbEasySiteProbe(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://user@example.com", "https://127.0.0.1", "https://example.com:8443", "https://machine.lan"} {
		if siteTarget(raw) != nil {
			t.Fatal("unexpected target", raw)
		}
	}
	for _, node := range []mockSiteNode{{candidate: "outside", protocol: "trojan"}, {candidate: "direct", protocol: "direct"}} {
		if siteCandidate(mockSiteGroup{}, node) {
			t.Fatal("unexpected candidate")
		}
	}
	target := siteTarget("https://example.com/test?key=secret#discard")
	if target == nil || target.String() != "https://example.com/test" {
		t.Fatal("not sanitized")
	}
	for _, status := range []int{204, 302, 403, 429, 503} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "HEAD" || r.RequestURI != "/test" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("unexpected request")
			}
			w.Header().Set("Location", "https://unused.invalid")
			w.WriteHeader(status)
		}))
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		node := mockSiteNode{candidate: "candidate", protocol: "trojan", peer: srv.Listener.Addr().String()}
		if !siteCandidate(mockSiteGroup{}, node) {
			t.Fatal("allowed candidate rejected")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		got := siteResponse(ctx, target, node, roots)
		cancel()
		srv.Close()
		if got != status {
			t.Fatalf("expected %d got %d", status, got)
		}
	}
}
