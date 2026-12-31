//go:build minirehs_regions

package secvec

import (
	"fmt"
	"net/url"
	"testing"
)

func TestDestinationColumnRoleIsolation(t *testing.T) {
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	const headers = " HTTP/1.1\r\nHost: shop.example\r\n"
	for _, row := range []struct {
		field, text string
		kind        HTTPBehavior
	}{
		{"next", "//other.invalid/account", HTTPBehaviorOpenRedirect},
		{"returnUrl", "https://shop.example@other.invalid/account", HTTPBehaviorOpenRedirect},
		{"url", "http://127.0.0.1/service", HTTPBehaviorSSRF},
		{"url", "http://[::1]/service", HTTPBehaviorSSRF},
		{"text", "office hours", 0},
		{"next", "/account", 0},
		{"next", "//shop.example/account", 0},
		{"next", "//SHOP.EXAMPLE/account", 0},
		{"url", "https://account:example@orders.internal:7443/status", 0},
		{"url", "https://cache.internal/status", 0},
		{"next", "https://shop.example/account", 0},
		{"image_url", "//assets.example/picture.jpg", 0},
		{"next", "//invalid-.example/picture", 0},
		{"source", "https://other.invalid/account", 0},
		{"text", "//assets.example/ok", 0},
	} {
		assignment := row.field + "=" + url.QueryEscape(row.text)
		for k, req := range []string{"GET /?" + assignment + headers + "\r\n", "POST /" + headers + "Content-Type: application/x-www-form-urlencoded\r\n\r\n" + assignment, "POST /" + headers + "Content-Type: application/json\r\n\r\n" + fmt.Sprintf("{%q:%q}", row.field, row.text)} {
			r, err := d.DetectInto([]byte(req), cfg, nil, &w)
			if err != nil {
				t.Fatal(err)
			}
			if row.kind != 0 && (!r.Alert || r.Evidence.Kind != row.kind) || row.kind == 0 && (r.Evidence.Kind == HTTPBehaviorOpenRedirect || r.Evidence.Kind == HTTPBehaviorSSRF) {
				t.Errorf("role=%s view=%d expected=%d got=%d alert=%v review=%v", row.field, k, row.kind, r.Evidence.Kind, r.Alert, r.Review)
			}
		}
	}
}

func TestDeclaredServiceNeedsIndependentWitness(t *testing.T) {
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, auth := range []string{"service:unused@backend.staging.internal:8443", "service:unused@backend.staging.example:8443"} {
		for _, field := range []string{"url", "next"} {
			ref := "https://" + auth + "/status/check"
			assignment := field + "=" + url.QueryEscape(ref)
			const tail = " HTTP/1.1\r\nHost: app.example\r\n"
			for i, raw := range []string{"GET /?" + assignment + tail + "\r\n", "POST /" + tail + "Content-Type: application/x-www-form-urlencoded\r\n\r\n" + assignment, "POST /" + tail + "Content-Type: application/json\r\n\r\n" + fmt.Sprintf("{%q:%q}", field, ref)} {
				z, e := d.DetectInto([]byte(raw), cfg, nil, &w)
				if e != nil {
					t.Fatal(e)
				}
				if field == "url" && z.Alert || field == "next" && !z.Alert {
					for _, slot := range w.values.slots {
						if slot.vector[Dim2xSubOpenRedirect] != 0 {
							t.Logf("bare=%v obf=%v redirect=%v new=%v dec=%v", slot.bare, slot.obfuscated, slot.redirect, slot.vector[DimValueNewCategories], slot.vector.decoded())
						}
					}
					t.Errorf("case=%d role=%s alert=%v source=%v", i, field, z.Alert, z.Attribution.Source)
				}
			}
		}
	}
}
