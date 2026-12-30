package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestEntityProjectionResolution(t *testing.T) {
	for _, ct := range []string{
		"application/json", "APPLICATION/JSON; charset=utf-8", "application/x-www-form-urlencoded",
		"application/problem+json;profile=abc", "application/x-ndjson", "application/graphql",
		"application/graphql; profile=json", "text/html", "text/html;key=json", "multipart/form-data; boundary=Ab",
		"application/protobuf", "application/octet-stream", "text/plain", "text/csv", "text/json", "invalid", "",
	} {
		for _, which := range []*plans.Direction{plans.RequestHead(), plans.ResponseHead()} {
			for _, dup := range []bool{false, true} {
				start := "POST / HTTP/1.1\r\n"
				if which == plans.ResponseHead() {
					start = "HTTP/1.1 200 OK\r\n"
				}
				if dup {
					start += "Content-Type: application/octet-stream\r\n"
				}
				data := []byte(start + "Content-type: " + ct + "\r\nContent-Length: 8\r\n\r\nbodydata")
				var h plans.Head
				var line plans.StartLine
				var field ragel.PropertyLine
				var ctl plans.Control
				var media plans.MediaType
				var key [64]byte
				_, rest := h.SplitStart(which, data, &line)
				var name string
				for len(rest) > 0 {
					var ln []byte
					ln, rest, _ = h.SplitHeader(rest, key[:], false, &field, &ctl)
					if len(ln) == 0 {
						break
					}
					if field.Role == plans.HeaderContentType {
						name, media, _ = ctl.ProjectMedia(field.Value(ln), nil).Values()
					}
				}
				view := plans.ProjectEntity(which, &h, media)
				if h.Declared != 8 || string(rest) != "bodydata" || h.Framing != plans.Fixed || name != strings.ToLower(ct) {
					t.Fatalf("wire mismatch %q", ct)
				}
				if dup {
					if _, ok := h.Body.Get(plans.EntityJSON); ok || h.Media.Status&ragel.Invalid == 0 {
						t.Fatalf("duplicate became unambiguous %q", ct)
					}
				}
				if which == plans.RequestHead() {
					if view.Active(plans.EntityJSON) != media.Has(plans.CTRawJSON) || view.Active(plans.EntityGraphQL) != (media.Has(plans.CTRawGraphQL) && !media.Has(plans.CTRawJSON)) ||
						view.Active(plans.EntityForm) != media.Has(plans.CTRawForm) || view.Active(plans.EntityRPC) != media.Has(plans.CTRawRPC) ||
						view.Active(plans.EntityMultipart) != media.Has(plans.CTMultipartBody) || view.Active(plans.EntityContainer) != media.Has(plans.CTJSON|plans.CTLines) {
						t.Fatalf("request %q %+v", ct, view)
					}
				} else if view.Active(plans.EntityJSON) != (media.Has(plans.CTRawJSON) && !media.Has(plans.CTRawHTML)) || view.Active(plans.EntityHTML) != media.Has(plans.CTRawHTML) || view.Active(plans.EntityDump) != media.Has(plans.CTRawDump) {
					t.Fatalf("response %q %+v", ct, view)
				}
			}
		}
	}
}
