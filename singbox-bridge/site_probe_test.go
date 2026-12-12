package main

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type localSite struct {
	adapter.Outbound
	server *httptest.Server
	t      *testing.T
}

func (s localSite) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if network != "tcp" || dest.String() != "example.com:443" {
		s.t.Fatalf("wrong dial target")
	}
	return (&net.Dialer{}).DialContext(ctx, network, s.server.Listener.Addr().String())
}

func TestProbeRestrictions(t *testing.T) {
	for _, raw := range []string{"https://user@example.org", "https://a.localhost", "https://127.0.0.1", "https://[::1]", "https://foo.local", "https://test.internal", "https://example.com:8080", "http://example.com", "https://a.com\\@b.org", "https://example.com:", "file:///root"} {
		if probeTarget(raw) != nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	if u := probeTarget("https://Example.com:443/test?user=123#part"); u == nil || u.String() != "https://example.com/test" {
		t.Fatal("target normalization")
	}
}

func TestProbeSiteThroughCandidate(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" || r.Host != "example.com" {
			t.Error("unexpected request metadata")
		}
		switch r.URL.Path {
		case "/refuse":
			w.WriteHeader(403)
		case "/redirect":
			http.Redirect(w, r, "https://example.com/no", 302)
		case "/wait":
			<-r.Context().Done()
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	node := localSite{server: server, t: t}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for path, want := range map[string]int{"/ok": 204, "/refuse": 403, "/redirect": 302, "/wait": -4} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		got := siteResponse(ctx, probeTarget("https://example.com"+path+"?x=y#abc"), node, roots)
		cancel()
		if got != want {
			t.Errorf("%s got %d, want %d", path, got, want)
		}
	}
	if calls.Load() != 4 {
		t.Fatal("unexpected redirect or retry")
	}
}

func TestProbeMembership(t *testing.T) {
	if err := stopRuntime(); err != nil {
		t.Fatal(err)
	}
	defer stopRuntime()
	path := writeRuntimeConfig(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{"type": "selector", "tag": "group", "outbounds": []string{"direct", "A", "nested"}},
			map[string]any{"type": "selector", "tag": "nested", "outbounds": []string{"A"}},
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 1, "tag": "A"},
			map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 2, "tag": "B"},
		},
	})
	if err := startRuntime(path); err != nil {
		t.Fatal(err)
	}
	manager := runtimeState.instance.Outbound()
	for _, name := range []string{"direct", "nested", "missing", "B"} {
		if code, _ := probeCandidate("https://example.com", "group", name); code != -2 {
			t.Errorf("accepted %s %d", name, code)
		}
	}
	if candidate(manager, "group", "A") == nil {
		t.Fatal("authorized proxy rejected")
	}
	g, _ := manager.Outbound("group")
	if g.(adapter.OutboundGroup).Now() != "direct" {
		t.Fatal("probe switched exit")
	}
}
