//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestWave2ActionFactsBehaviorAndSlotWitnesses(t *testing.T) {
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()

	cases := []struct {
		name      string
		req       string
		wantAlert bool
		wantBeh   HTTPBehavior
	}{
		{
			name:      "callback_endpoint_behavior",
			req:       "GET /probe?cb=http://x9f8a7b6c5.oastify.com/ping HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantAlert: true,
			wantBeh:   HTTPBehaviorCallback,
		},
		{
			name:      "cl_te_smuggling_behavior",
			req:       "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			wantAlert: true,
			wantBeh:   HTTPBehaviorSmuggling,
		},
		{
			name:      "evasion_unicode_path_decoded_inline",
			req:       "GET /files/%uff0e%uff0e/etc/passwd HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantAlert: true,
		},
		{
			name:      "clean_benign_request_stays_safe",
			req:       "GET /api/v1/items?page=2&sort=asc HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\n\r\n",
			wantAlert: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := det.DetectInto([]byte(tc.req), cfg, nil, &w)
			if err != nil {
				t.Fatalf("DetectInto error: %v", err)
			}
			if res.Alert != tc.wantAlert {
				t.Fatalf("Alert=%v want %v (Review=%v Source=%s Beh=%d)", res.Alert, tc.wantAlert, res.Review, res.Attribution.Source, res.Evidence.Kind)
			}
			if tc.wantBeh != 0 && res.Evidence.Kind != tc.wantBeh {
				t.Fatalf("Evidence.Kind=%d want %d (Source=%s)", res.Evidence.Kind, tc.wantBeh, res.Attribution.Source)
			}
		})
	}
}
