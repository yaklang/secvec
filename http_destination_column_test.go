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
