package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

func TestEntityProjectionResolution(t *testing.T) {
	for _, ct := range []string{
		"application/json", "APPLICATION/JSON; charset=utf-8", "application/x-www-form-urlencoded",
		"application/problem+json;profile=abc", "application/x-ndjson", "application/graphql",
		"application/graphql; profile=json", "text/html", "text/html;key=json", "multipart/form-data; boundary=Ab",
		"application/protobuf", "application/octet-stream", "text/plain", "text/csv", "text/json", "invalid", "",
	} {
		for _, which := range []*ragel.HTTPPlan{httpplan.Request(), httpplan.Response()} {
			for _, dup := range []bool{false, true} {
				start := "POST / HTTP/1.1\r\n"
				if which == httpplan.Response() {
					start = "HTTP/1.1 200 OK\r\n"
				}
				if dup {
					start += "Content-Type: application/octet-stream\r\n"
				}
				data := []byte(start + "Content-type: " + ct + "\r\nContent-Length: 8\r\n\r\nbodydata")
				var h ragel.HTTPHead
				var line ragel.StartLine
				var field ragel.HeaderLine
				var ctl ragel.HTTPControl
				var media httpMedia
				var key [64]byte
				_, rest := h.SplitStart(which, data, &line)
				var name string
				for len(rest) > 0 {
					var ln []byte
					ln, rest, _ = h.SplitHeader(rest, key[:], false, &field, &ctl)
					if len(ln) == 0 {
						break
					}
					if field.Role == httpplan.HeaderContentType {
						name, media, _ = (*httpParamBatch)(nil).consumeMedia(field.Value(ln), &ctl)
					}
				}
				view := projectEntity(which, &h, media)
				if h.Declared != 8 || string(rest) != "bodydata" || h.Framing != ragel.HTTPFixed || name != strings.ToLower(ct) {
					t.Fatalf("wire mismatch %q", ct)
				}
				if dup {
					if _, ok := h.Body.Get(httpplan.EntityJSON); ok || h.Media.Status&ragel.Invalid == 0 {
						t.Fatalf("duplicate became unambiguous %q", ct)
					}
				}
				if which == httpplan.Request() {
					if view.active(httpplan.EntityJSON) != media.has(httpplan.CTRawJSON) || view.active(httpplan.EntityGraphQL) != (media.has(httpplan.CTRawGraphQL) && !media.has(httpplan.CTRawJSON)) ||
						view.active(httpplan.EntityForm) != media.has(httpplan.CTRawForm) || view.active(httpplan.EntityRPC) != media.has(httpplan.CTRawRPC) ||
						view.active(httpplan.EntityMultipart) != media.has(httpplan.CTMultipartBody) || view.active(httpplan.EntityContainer) != media.has(httpplan.CTJSON|httpplan.CTLines) {
						t.Fatalf("request %q %+v", ct, view)
					}
				} else if view.active(httpplan.EntityJSON) != (media.has(httpplan.CTRawJSON) && !media.has(httpplan.CTRawHTML)) || view.active(httpplan.EntityHTML) != media.has(httpplan.CTRawHTML) || view.active(httpplan.EntityDump) != media.has(httpplan.CTRawDump) {
					t.Fatalf("response %q %+v", ct, view)
				}
			}
		}
	}
}
