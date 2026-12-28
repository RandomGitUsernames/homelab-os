package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"homelab-agent/internal/auth"
	"homelab-agent/internal/safeops"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMutationContract(t *testing.T) {
	installTestSite(t)
	service := securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		method, host, origin, site, path string
		want                             int
	}{
		{"POST", "console.example", "", "", "/api/v1/service", 403},
		{"POST", "console.example", "http://console.example", "", "/api/v1/service", 204},
		{"POST", "console.example", "http://console.example", "cross-site", "/api/v1/service", 403},
		{"POST", "console.example", "null", "", "/api/v1/service", 403},
		{"POST", "speed.example", "http://speed.example", "", "/api/v1/service", 403},
		{"POST", "speed.example", "http://speed.example", "", "/api/v1/lan-speed/up", 204},
		{"GET", "speed.example", "", "same-origin", "/api/v1/speedtest/stream", 204},
		{"GET", "speed.example", "", "", "/api/v1/speedtest/stream", 403},
		{"POST", "speed.example", "http://speed.example", "", "/api/v1/speedtest", 204},
		{"GET", "console.example", "", "same-origin", "/api/v1/speedtest/stream", 204},
		{"GET", "console.example", "", "", "/api/v1/speedtest/stream", 403},
		{"GET", "console.example", "", "", "/api/v1/health", 204},
	} {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Host = tc.host
		r.RemoteAddr = "127.0.0.1:4321"
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		service.ServeHTTP(rr, r)
		if rr.Code != tc.want {
			t.Errorf("%v = %d", tc, rr.Code)
		}
	}
}

func TestSpeedStreamCookieSSEWithoutFetchMetadata(t *testing.T) {
	installTestSite(t)
	service := securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	stream := func(t *testing.T, mutate func(*http.Request)) int {
		t.Helper()
		rr := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/v1/speedtest/stream", nil)
		r.Host = "console.example"
		r.RemoteAddr = "127.0.0.1:4321"
		if mutate != nil {
			mutate(r)
		}
		service.ServeHTTP(rr, r)
		return rr.Code
	}
	withCookie := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "session-value"})
	}
	// Chrome 158-style same-origin EventSource: no Sec-Fetch-* metadata and
	// no Origin header, but the session cookie and the EventSource-mandated
	// Accept header are present.
	if got := stream(t, func(r *http.Request) {
		r.Header.Set("Accept", "text/event-stream")
		withCookie(r)
	}); got != 204 {
		t.Errorf("cookie SSE without fetch metadata = %d, want 204", got)
	}
	// Without the session cookie the request is not trusted; auth would 401.
	if got := stream(t, func(r *http.Request) {
		r.Header.Set("Accept", "text/event-stream")
	}); got != 403 {
		t.Errorf("cookieless SSE = %d, want 403", got)
	}
	// Top-level navigation and subresource shapes must not pass even with a
	// cookie: only the EventSource Accept value is trusted.
	for _, accept := range []string{"text/html,application/xhtml+xml", "image/avif,image/webp,*/*", "*/*"} {
		if got := stream(t, func(r *http.Request) {
			r.Header.Set("Accept", accept)
			withCookie(r)
		}); got != 403 {
			t.Errorf("Accept %q = %d, want 403", accept, got)
		}
	}
	// A cross-origin Origin still blocks regardless of cookie and Accept.
	if got := stream(t, func(r *http.Request) {
		r.Header.Set("Origin", "http://evil.example")
		r.Header.Set("Accept", "text/event-stream")
		withCookie(r)
	}); got != 403 {
		t.Errorf("cross-origin SSE = %d, want 403", got)
	}
	// The legacy Sec-Fetch-Site path keeps working without a cookie.
	if got := stream(t, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Accept", "text/event-stream")
	}); got != 204 {
		t.Errorf("legacy sec-fetch SSE = %d, want 204", got)
	}
	// Proxy stream shares the same trigger surface and the same rule.
	rr := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/proxy-speedtest/stream", nil)
	r.Host = "console.example"
	r.RemoteAddr = "127.0.0.1:4321"
	r.Header.Set("Accept", "text/event-stream")
	withCookie(r)
	service.ServeHTTP(rr, r)
	if rr.Code != 204 {
		t.Errorf("proxy cookie SSE = %d, want 204", rr.Code)
	}
}

func TestEssentialServicesProtected(t *testing.T) {
	a := &Agent{}
	mux := http.NewServeMux()
	(systemRoutes{a}).register(mux)
	for _, name := range []string{"uhttpd", "dockerd", "dnsmasq"} {
		for _, op := range []string{"stop", "restart"} {
			if name == "dnsmasq" && op == "restart" {
				continue
			}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/service", strings.NewReader(fmt.Sprintf(`{"name":"%s","action":"%s"}`, name, op))))
			if rr.Code != 403 {
				t.Fatalf("%s %s=%d", name, op, rr.Code)
			}
		}
	}
}

type inspectOnly struct{ t *testing.T }

func (x inspectOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/json") {
		x.t.Fatal("protected actions must not be sent")
	}
	rr := httptest.NewRecorder()
	fmt.Fprintf(rr, `{"Name":"/caddy-tls","Id":"%s"}`, strings.Repeat("1", 64))
	return rr.Result(), nil
}
func TestConsoleContainerProtected(t *testing.T) {
	client := &http.Client{Transport: inspectOnly{t}}
	a := &Agent{life: agentLifecycle{dockerClient: client, dockerActionClient: client}}
	mux := http.NewServeMux()
	(dockerRoutes{a}).register(mux)
	for _, op := range []string{"stop", "restart"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/docker/111111111111/"+op, nil))
		if rr.Code != 403 {
			t.Fatal(rr.Code)
		}
	}
}
func TestRescue(t *testing.T) {
	dir := t.TempDir()
	cert, err := rescueCert(dir + "/ip.pem")
	if err != nil {
		t.Fatal(err)
	}
	again, err := rescueCert(dir + "/ip.pem")
	if err != nil || string(cert.Certificate[0]) != string(again.Certificate[0]) {
		t.Fatal("certificate changed")
	}
	path := filepath.Join(dir, "fixture")
	if err := os.WriteFile(path, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &safeops.Store{Config: map[string]string{"dhcp": path}, Dir: dir, Boot: "sim", Elapsed: func() time.Duration { return time.Second }, Restore: func(safeops.Service) error { return nil }}
	handle := rescueHandler(store)
	send := func(host, addr, origin, path, id string) int {
		method := "GET"
		if id != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(url.Values{"id": {id}}.Encode()))
		r.Host = host
		r.TLS = &tls.ConnectionState{}
		r.RemoteAddr = addr + ":4321"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		rr := httptest.NewRecorder()
		handle.ServeHTTP(rr, r)
		return rr.Code
	}
	ip := "192.0.2.7"
	installTestSite(t)
	id, err := store.Apply(safeops.Service{Name: "dhcp"}, []byte("base"), []byte("candidate"))
	if err != nil || store.Ready(id) != nil {
		t.Fatal(err)
	}
	if send(rescueHost, ip, "", "/", "") != 200 || send(rescueHost, "198.51.100.5", "", "/", "") != 403 || send(rescueHost, ip, "", "/api/v1/service", "") != 404 || send(rescueHost, ip, "", "/undo", id) != 403 {
		t.Fatal("LAN recovery scope")
	}
	if send(rescueHost, ip, "https://"+rescueHost, "/undo", id) != 303 || store.HasPending() {
		t.Fatal("undo")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "base" {
		t.Fatal("not restored")
	}
}
func TestUCIIsolated(t *testing.T) {
	if os.Getenv("HOMELAB_TEST_UCI") != "yes" {
		t.Skip("OpenWrt fixture")
	}
	for _, name := range []string{"sqm", "dhcp"} {
		base, err := os.ReadFile("/etc/config/" + name)
		if err != nil {
			t.Fatal(err)
		}
		before := []byte("config test 'fixture'\n option state 'old'\n")
		result, err := stageUCI(context.Background(), name, before, [][]string{{"set", name + ".fixture.state=new"}})
		if err != nil || !strings.Contains(string(result), "'new'") {
			t.Fatal(name, err)
		}
		now, err := os.ReadFile("/etc/config/" + name)
		if err != nil || string(now) != string(base) {
			t.Fatal("live configuration changed")
		}
	}
}
