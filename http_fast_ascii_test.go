//go:build minirehs_regions

package secvec

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"math"
	"strings"
	"testing"
)

func TestFastHTTPASCIIZeroULPParity(t *testing.T) {
	reqs := []string{
		"GET /en/products/classic-cotton-shirt-123?utm_source=google&utm_medium=cpc&topUrl=https://www.banggood.com/deals&service=diner-web-grubhub HTTP/1.1\r\n" +
			"Host: shop.example.com\r\n" +
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36\r\n" +
			"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n" +
			"Accept-Language: en-US,en;q=0.9\r\n" +
			"Sec-CH-UA: \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"126\", \"Google Chrome\";v=\"126\"\r\n" +
			"Sec-CH-UA-Platform: \"Windows\"\r\n" +
			"Origin: https://shop.example.com\r\n" +
			"Referer: https://www.shutterfly.com/prints?page=2&sort=popular\r\n" +
			"Cookie: OptanonAlertBoxClosed=2024-10-11T15:30:00.000Z; _cmp_a=%7B%22purposes%22%3A%7B%22a%22%3Atrue%2C%22p%22%3Atrue%2C%22m%22%3Atrue%2C%22t%22%3Atrue%7D%2C%22v%22%3A%222.6%22%2C%22timestamp%22%3A1728672527418%7D; rxvt=1728316610440|1728313401027; _clsk=8hf8l1%7C1728672527418%7C9%7C1%7Cu.clarity.ms%2Fcollect; dataservices_customer_group=%7B%22customerGroupCode%22%3A%22356a192b7913b04c54574d18c28d46e6395428ab%22%7D; scarab.visitor=%2290AC2017869E751%22; datadome=WNvzWPeZKYf~9x8a7b6c5d4e3f2a1b; _shopify_essential=:AZKN1234567890abcdef:; _uetsid=abcd1234|2|fpx|0|1745; QueueITAccepted-SDFrts345E-V3_safetynet=EventId%3Dsafetynet%26QueueId%3D5dd1c318-0839-4f6d-88dc-1be9f2ce8d90%26RedirectType%3Dsafe; acs_usuc_t=x_csrf=42chdova5mlb&acs_rt=e808cc604d1a43d88fc278ca2fe9e8e6; __gads=ID=892019125572a041:T=1728920717:RT=1728921343:S=ALNI_MYaNdYUGt7omM5oOkp0IkhxKAiu5A; OptanonConsent=isGpcEnabled=0&datestamp=Fri+Oct+11+2024+15:30:00+GMT+0000&version=202409.1.0; sgcookie=E100qIgPgKMW90kmrTb1XOJLGg==; refresh_jwt=U2FsdGVkX1+9x8a7b6c5d4e3f2a1b==\r\n\r\n",
		"POST /api/v2/pixel/register HTTP/1.1\r\n" +
			"Host: api.example.com\r\n" +
			"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15\r\n" +
			"Accept: application/json, text/plain, */*\r\n" +
			"Content-Type: application/json\r\n" +
			"Referer: https://servedby.flashtalking.com/container/13972;105170;10773;iframe/?ft_referrer=https://hopper.com\r\n" +
			"Cookie: _hjSession=eyJhbGciOiJIUzI1NiJ9; uidb64=dWlkPVlXRmxNMkUzWm1FdE1UWXhNQzAwTkRZMExXSXpPRGt0TnpNMk1UVTFOVGMzWTJNNA; _clck=dkpj2n%7C2%7Cfpx%7C0%7C1745; flags=a,b!c#d*e\r\n\r\n" +
			`{"schema_id":"web_pixels_manager_pixel_register/3.6","version":"0.0.475","sample_rate":"0.05","hostname":"postmates.com","custom_error":"net::ERR_ABORTED","pageIdentifier":"page.Flight-Search-Roundtrip.Out","customerId":"qIgPgKMW90kmrTb1XOJLGg==","url":"https://hopper.com/","note":"It's a clean prose message today","redirect":"//evil.example.com","cmd":"1; id"}`,
		"GET /redirect?next=https://evil.example.com/phish HTTP/1.1\r\n" +
			"Host: app.example.com\r\n" +
			"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0\r\n\r\n",
		"POST /upload/profile HTTP/1.1\r\n" +
			"Host: app.example.com\r\n" +
			"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
			"avatar=shell.php.jpg&path=../../etc/passwd&filter=(|(uid=*)(cn=admin))",
		"GET /catalog/items?ctx=sdk_version%3A5.10.0%2Capi%3Afetch%2Cenv%3Aproduction&ref=https%3A%2F%2Fwww.wayfair.com%2Frugs%2Fpdp%2Farea-rug.html%3Fpiid%3D98426028%2C98426029 HTTP/1.1\r\n" +
			"Host: shop.example.com\r\n" +
			"Cookie: _clck=dkpj2n%7C2%7Cfpx%7C0%7C1745; octane%2Fshopify%2Fid=06c528a1-3b7e-4c91-8a10-991122334455; b64sess=eyJpZCI6IjFlZGI2NDY1LTQ5YTAtNDIwZC04NWI5LThjY2I2NTcxMTI4NCJ9; cart_json={%22customer%22:1728672419%2C%22cart%22:%22empty%22%2C%22region%22:%22US-CA%22}\r\n\r\n",
	}

	// A failed telemetry proof must hand the original view back to the
	// stream scanner, even when part of the prefix has been decoded.
	for _, value := range []string{"one::two", "%22label%22", ":summer:linen", "color%3Dblue%26lang%3Den", "blue%2Fred", "blue%2Cwarm%7Csky", "12%3A06%2C19%3A44", "north,east,west,central"} {
		reqs = append(reqs, "GET /catalog?shade="+value+" HTTP/1.1\r\nHost: shop.test\r\nCookie: display="+value+"\r\n\r\n")
	}

	// Exercise both sides of the deferred transition and sketch boundaries.
	// A repeated alphabet also exposes rounding differences in local entropy.
	for _, width := range []int{48, 64, 65, 128, 255, 256, 257, 384, 511, 512, 513, 2047, 2048} {
		for _, token := range []string{"Blue", "FR-FR", "12.50", "a%7Cb%7C", "en-US,es,"} {
			v := strings.Repeat(token, 1+width/len(token))[:width]
			reqs = append(reqs, "GET /store/products?color="+v+" HTTP/1.1\r\nHost: shop.test\r\nAccept: application/json\r\nCookie: locale=en; color="+v+"\r\n\r\n")
			body := "region=" + v
			reqs = append(reqs, fmt.Sprintf("POST /orders HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
		}
	}
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	screenCfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}

	// Force the dense consumer to retain zero-signal fields. Compare the
	// complete evidence and ranks, including work saved by the fast pass.
	dense := screenCfg
	dense.SparseActive, dense.DisableSparseActive = false, true
	var wFast, wRef HTTPRegionWorkspace
	defer wFast.Close()
	defer wRef.Close()
	for idx, req := range reqs {
		raw := []byte(req)

		detFast, err := det.DetectInto(raw, screenCfg, nil, &wFast)
		if err != nil {
			t.Fatalf("req[%d] fast DetectInto error: %v", idx, err)
		}

		detRef, err := det.DetectInto(raw, dense, nil, &wRef)
		if err != nil {
			t.Fatalf("req[%d] ref DetectInto error: %v", idx, err)
		}

		repFast, repRef := &detFast.Regions, &detRef.Regions
		if idx == 0 && repFast.Stats.BatchedFields >= repRef.Stats.BatchedFields {
			t.Errorf("req[0] expected BatchedFields reduction on clean browser request, got fast=%d ref=%d",
				repFast.Stats.BatchedFields, repRef.Stats.BatchedFields)
		}
		if len(repFast.Fields) != len(repRef.Fields) {
			t.Fatalf("req[%d] field count mismatch: fast=%d ref=%d", idx, len(repFast.Fields), len(repRef.Fields))
		}
		for fi := range repFast.Fields {
			gf, wf := &repFast.Fields[fi], &repRef.Fields[fi]
			if gf.Index != wf.Index || gf.Name != wf.Name || gf.Location != wf.Location || gf.Identifier != wf.Identifier || gf.Window != wf.Window {
				t.Fatalf("req[%d] field[%d] meta/window mismatch: fast=%+v ref=%+v", idx, fi, gf, wf)
			}
			if math.Float32bits(gf.Rank) != math.Float32bits(wf.Rank) {
				t.Fatalf("req[%d] field[%d] (%s) rank ULP mismatch: fast=%08x (%v) ref=%08x (%v)",
					idx, fi, gf.Name, math.Float32bits(gf.Rank), gf.Rank, math.Float32bits(wf.Rank), wf.Rank)
			}
			for d := 0; d < len(gf.Vector); d++ {
				if math.Float32bits(gf.Vector[d]) != math.Float32bits(wf.Vector[d]) {
					t.Fatalf("req[%d] field[%d] (%s) dim[%d] ULP mismatch: fast=%08x (%v) ref=%08x (%v)",
						idx, fi, gf.Name, d, math.Float32bits(gf.Vector[d]), gf.Vector[d], math.Float32bits(wf.Vector[d]), wf.Vector[d])
				}
			}
		}
		if detFast.Alert != detRef.Alert || detFast.Review != detRef.Review || detFast.Incomplete != detRef.Incomplete ||
			detFast.Outcome != detRef.Outcome || detFast.Evidence != detRef.Evidence || detFast.Attribution != detRef.Attribution {
			t.Fatalf("req[%d] DetectInto mismatch:\n fast=%+v\n  ref=%+v", idx, detFast, detRef)
		}
	}
}

func TestDelayedHTTPScalarProjectionParity(t *testing.T) {
	for _, n := range []int{48, 64, 65, 127, 248, 255, 256, 257, 301, 384, 512, 513, maxHTTPFastScalarBytes} {
		v := []byte(strings.Repeat("Blue", n/4+1)[:n])
		for _, style := range []string{"plain", "delimited", "encoded"} {
			if style != "plain" && n > 384 {
				continue
			}
			raw, norm, pct := v, v, 0
			if style != "plain" {
				raw = append([]byte(nil), v...)
				raw[4] = '|'
				norm = raw
				if style == "encoded" {
					raw = []byte(strings.Replace(string(norm), "|", "%7C", 1))
					pct = 1
				}
			}
			project := func(p *pendingSpectrum) (out PVec2x) {
				if style == "plain" {
					projectHTTPScalarCandidate(raw, cleanIdent, &out, p)
				} else {
					projectHTTPDelimitedTelemetryScalar(raw, norm, pct, &out, p)
				}
				if p != nil && p.n > 0 {
					p.finish(&out, nil)
				}
				return out
			}
			ref := project(nil)
			for _, withKeys := range []bool{false, true} {
				var p pendingSpectrum
				if withKeys {
					b := ragel.NewSketchBuffer12(maxPendingRaw)
					if pct == 0 && n <= maxPendingScalar {
						b.DeferRegionRawSketch12(n)
					} else {
						b.DeferRegionCompactSketch12(ragel.TrackRaw, n)
					}
					p.deferred = b.View()
				}
				if got := project(&p); got != ref {
					for d := range got {
						if got[d] != ref[d] {
							t.Errorf("%s n=%d keys=%t dim=%d got=%g want=%g", style, n, withKeys, d, got[d], ref[d])
							break
						}
					}
				}
			}
		}
	}
}
