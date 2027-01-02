//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"testing"
)

func wave3PostReq(ct, body string) []byte {
	return []byte(fmt.Sprintf("POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(body), body))
}

func TestWave3UnframedMultipartAndBinaryMedia(t *testing.T) {
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	defer w.Close()

	// Unframed POST multipart with PHP upload disguised as image/png must alert.
	atk := []byte("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: multipart/form-data; boundary=B123\r\n\r\n" +
		"--B123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\nContent-Type: image/png\r\n\r\n" +
		"<?php system($_GET['c']); ?>\r\n--B123--\r\n")
	res, err := det.DetectInto(atk, cfg, nil, &w)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Alert {
		t.Fatalf("expected unframed disguised PHP multipart upload to alert, got alert=%v review=%v inc=%v", res.Alert, res.Review, res.Incomplete)
	}

	// Clean binary GIF upload with Content-Length must not trigger false positive.
	var clean bytes.Buffer
	body := "--B456\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"icon.gif\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\r\n--B456--\r\n"
	clean.WriteString("POST /avatar HTTP/1.1\r\nHost: example.com\r\nContent-Type: multipart/form-data; boundary=B456\r\nContent-Length: ")
	clean.WriteString("127\r\n\r\n")
	clean.WriteString(body)
	resClean, err := det.DetectInto(clean.Bytes(), cfg, nil, &w)
	if err != nil {
		t.Fatal(err)
	}
	if resClean.Alert {
		t.Fatalf("expected clean GIF multipart upload to stay benign, got alert=%v src=%s", resClean.Alert, resClean.Attribution.Source)
	}
}

func TestWave3InertHTMLAndMIMEHTMLVerification(t *testing.T) {
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	defer w.Close()

	// Benign MIME-HTML document must be cleared.
	benign := "Content-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><html><head><title>Status</title></head><body><h1>Service OK</h1><p>All systems operational.</p></body></html>"
	reqBenign := wave3PostReq("text/plain", benign)
	resB, err := det.DetectInto(reqBenign, cfg, nil, &w)
	if err != nil {
		t.Fatal(err)
	}
	if resB.Alert {
		t.Fatalf("expected passive MIME-HTML document to stay benign, got alert=%v src=%s", resB.Alert, resB.Attribution.Source)
	}

	// Active XSS inside MIME-HTML document must still alert.
	evil := "Content-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><html><head><title>Status</title></head><body><script>alert(1)</script></body></html>"
	reqEvil := wave3PostReq("text/plain", evil)
	resE, err := det.DetectInto(reqEvil, cfg, nil, &w)
	if err != nil {
		t.Fatal(err)
	}
	if !resE.Alert {
		t.Fatalf("expected MIME-HTML with <script> to alert, got alert=%v review=%v", resE.Alert, resE.Review)
	}
}

func TestWave3SinglePassScalarProofs(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
	}{
		{"smuggling", "POST /admin HTTP/1.1\r\nHost: internal\r\nContent-Length: 0\r\n\r\nGET /secret HTTP/1.1\r\nHost: internal\r\n\r\n"},
		{"upload_config", "AddType application/x-httpd-php .jpg\n"},
		{"ssrf_metadata", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
	}
	for _, tc := range cases {
		res, err := m.DetectPayloadResult([]byte(tc.input), PayloadResultOptions{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !res.Alert {
			t.Fatalf("%s: expected alert=true, got alert=%v review=%v family=%s", tc.name, res.Alert, res.Review, res.Family)
		}
	}
}
