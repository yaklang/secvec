//go:build minirehs_regions

package secvec_test

import (
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestHTTPProtocolAndDeobfuscationZeroAlloc(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})

	// 1. Single-scalar nested Protobuf submessage (e.g. Chrome GetHints J\x02\x08\x06) must pass without false REVIEW.
	protoBody := "\n\x10\n\x0eliliputing.com\x10\x14\x10\x17\x18\x02\"\x18\n\x16http://liliputing.com/(\x03(\x02:\x05en-USJ\x02\x08\x06"
	protoReq := []byte("POST /v1:GetHints?key=AIzaSyTestKey12345 HTTP/1.1\r\nHost: optimizationguide-pa.googleapis.com\r\nContent-Type: application/x-protobuf\r\nContent-Length: 65\r\n\r\n" + protoBody)
	det, err := d.DetectInto(protoReq, cfg, nil, &w)
	if err != nil || det.Alert || det.Review || det.Incomplete {
		t.Fatalf("expected single-scalar nested Protobuf submessage to pass cleanly: err=%v alert=%t review=%t inc=%t", err, det.Alert, det.Review, det.Incomplete)
	}

	// 2. Chromium DomainReliability beacon with protocol="SPDY" and status="tcp.connection.closed"
	beaconBody := `{"entries":[{"failure_data":{"custom_error":"net::ERR_CONNECTION_CLOSED"},"network_changed":false,"protocol":"SPDY","request_age_ms":136,"request_elapsed_ms":24,"sample_rate":1.0,"server_ip":"127.0.0.1:8081","status":"tcp.connection.closed","url":"https://beacons.gcp.gvt2.com/","was_proxied":true}],"reporter":"chrome"}`
	beaconReq := []byte("POST /domainreliability/upload HTTP/1.1\r\nHost: beacons.gcp.gvt2.com\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 320\r\n\r\n" + beaconBody)
	det, err = d.DetectInto(beaconReq, cfg, nil, &w)
	if err != nil || det.Alert || det.Review || det.Resolution != sv.HTTPResolvedProxy {
		t.Fatalf("expected SPDY DomainReliability beacon to resolve via HTTPResolvedProxy: err=%v alert=%t review=%t res=%#x", err, det.Alert, det.Review, det.Resolution)
	}

	// 3. Multi-label public FQDN starting with "localhost." (not RFC 6761 .localhost TLD) must not trigger AtkAuthTamper
	qqReq := []byte("GET /pc_querystatus?appid=1001&r=0.19 HTTP/1.1\r\nHost: localhost.ptlogin2.qq.com:4301\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	det, err = d.DetectInto(qqReq, cfg, nil, &w)
	if err != nil || det.Alert || det.Review {
		t.Fatalf("expected public FQDN localhost.ptlogin2.qq.com to pass cleanly: err=%v alert=%t review=%t", err, det.Alert, det.Review)
	}
	// RFC 6761 .localhost spoof in X-Forwarded-Host must still alert
	spoofReq := []byte("GET /admin HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-Host: admin.localhost\r\n\r\n")
	det, err = d.DetectInto(spoofReq, cfg, nil, &w)
	if err != nil || !det.Alert {
		t.Fatalf("expected X-Forwarded-Host: admin.localhost to alert: err=%v alert=%t", err, det.Alert)
	}

	// 4. Search-engine Referer with CJK natural-language SQL discussion and natural English prose collisions
	benignCases := []string{
		"POST /fd/ls/lsp.aspx HTTP/1.1\r\nHost: cn.bing.com\r\nReferer: https://cn.bing.com/search?q=site:segmentfault.com%20union%20select%20%E5%85%B3%E9%94%AE%E5%AD%97%E6%80%8E%E4%B9%88%E7%94%A8\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
		"GET /collect?msg=The%20union%20leaders%20select%20their%20representatives%20from%20among%20the%20members. HTTP/1.1\r\nHost: analytics.example.com\r\n\r\n",
		"GET /fd/ls/l?IG=The%20doctor%20advised:%20in%20the%20case%20when%20you%20feel%20chest%20pain,%20seek%20medical%20help%20immediately.%20then,%20we%20can%20address%20the%20issue%20promptly%20and%20effectively. HTTP/1.1\r\nHost: cn.bing.com\r\n\r\n",
	}
	for i, tc := range benignCases {
		det, err = d.DetectInto([]byte(tc), cfg, nil, &w)
		if err != nil || det.Alert || det.Review {
			t.Fatalf("benign prose/search case %d failed: err=%v alert=%t review=%t attr=%+v evid=%+v res=%#x", i, err, det.Alert, det.Review, det.Attribution, det.Evidence, det.Resolution)
		}
	}
	// Real Referer SQLi must still alert
	realRefSQLi := []byte("GET / HTTP/1.1\r\nHost: shop.example.com\r\nReferer: https://shop.example.com/item?id=1'%20UNION%20SELECT%201,username,password%20FROM%20users--\r\n\r\n")
	det, err = d.DetectInto(realRefSQLi, cfg, nil, &w)
	if err != nil || !det.Alert {
		t.Fatalf("expected real Referer SQLi to alert: err=%v alert=%t", err, det.Alert)
	}

	// 5. Obfuscated JS bracket/escape/concat/JSFuck and Base64-peeled attacks must alert with 0 heap allocations
	attackCases := [][]byte{
		[]byte("GET /xss?name=parent%5B%27%5Cx65%5Cx76%5Cx61%5Cx6c%27%5D%28%27alert(1)%27%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /xss?name=top%5B%27%5Cu%7B0061%7D%5Cu%7B006c%7D%5Cu%7B0065%7D%5Cu%7B0072%7D%5Cu%7B0074%7D%27%5D%281%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /xss?name=window%5B%27ale%27%2B%27rt%27%5D%28window%5B%27doc%27%2B%27ument%27%5D%5B%27domain%27%5D%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /xss?name=self%5B%2F*foo*%2F%27alert%27%2F*bar*%2F%5D%281%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /xss?name=globalThis%5B%2Fal%2F.source%2B%2Fert%2F.source%5D%28%2FXSS%2F.source%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /xss?name=this%5B%28%2B%7B%7D%2B%5B%5D%29%5B%2B%21%21%5B%5D%5D%2B%28%21%5B%5D%2B%5B%5D%29%5B%2B%21%21%5B%5D%5D%5D%281%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("PUT /?retain=e3sgMzMzMSozMzMwIH19 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
		[]byte("GET /sqli?id=%7B%22id%22%3A%22MSB8fCB3aG9hbWkgfHwg%22%7D HTTP/1.1\r\nHost: app.invalid\r\n\r\n"),
	}
	for i, req := range attackCases {
		det, err = d.DetectInto(req, cfg, nil, &w)
		if err != nil || !det.Alert {
			t.Fatalf("expected obfuscated attack case %d to alert: err=%v alert=%t review=%t", i, err, det.Alert, det.Review)
		}
	}

	allocs := testing.AllocsPerRun(200, func() {
		for _, req := range attackCases {
			_, _ = d.DetectInto(req, cfg, nil, &w)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 heap allocations on DetectInto hot path, got %.2f allocs/op", allocs)
	}
}
