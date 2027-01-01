//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestHTTPObfuscatedProxyStatusPair(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const head = "POST /reports HTTP/1.1\r\nHost: collector.example.test\r\nContent-Type: application/json\r\n\r\n"
	const entry = `{"network_changed":false,"protocol":"HTTP/2","request_age_ms":1,"request_elapsed_ms":2,"sample_rate":1,"server_ip":"127.0.0.1:8080","status":"tcp.connection.closed","url":"https://a.example.test/","was_proxied":true,"failure_data":{"custom_error":"net::ERR_CONNECTION_CLOSED"}}`
	reset := strings.ReplaceAll(strings.ReplaceAll(entry, "closed", "reset"), "CLOSED", "RESET")
	mixed := strings.Replace(entry, "CLOSED", "RESET", 1) + "," + strings.Replace(reset, "RESET", "CLOSED", 1)
	for _, v := range []struct {
		rows string
		want bool
	}{{entry + "," + reset, true}, {mixed, false}} {
		raw := []byte(head + `{"entries":[` + v.rows + `],"reporter":"chrome"}`)
		r, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || r.Incomplete || (r.Resolution == secvec.HTTPResolvedProxy) != v.want {
			t.Errorf("want=%v got=%#x incomplete=%v err=%v", v.want, r.Resolution, r.Incomplete, err)
		}
	}
}

func TestHTTPObfuscatedCacheRoleIsolation(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, ref secvec.HTTPRegionWorkspace
	defer w.Close()
	defer ref.Close()
	if err := w.SetHeaderCache(1); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"Accept", "Accept", "User-Agent", "User-Agent"} {
		raw := []byte("GET / HTTP/1.1\r\n" + name + ": Browser/1.0 (Client)\r\n\r\n")
		compareHeaderCache(t, d, cfg, &ref, &w, raw)
		lookups, hits, _ := w.HeaderCacheStats()
		if lookups != uint64(i+1) || hits != uint64((i+1)/2) {
			t.Fatalf("after %s got %d lookups, %d hits", name, lookups, hits)
		}
	}
}
