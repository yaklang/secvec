package secvec

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/httpplan"
)

// Compare the combined declaration to the original per-consumer
// semantics. Mixed case and parameter values belong to the wire view.
func TestProjectedMediaParity(t *testing.T) {
	check := func(value string) {
		raw := []byte(value)
		low, m, special := (*httpParamBatch)(nil).projectMedia(raw)
		want := strings.ToLower(value)
		if len(raw) <= 64 {
			a := bytes.Clone(raw)
			for i, b := range a {
				a[i] = asciiLowerLUT[b]
			}
			want = string(a)
		}
		if string(raw) != value || low != want || special != headerValueDelimiters.Contains(raw) {
			t.Fatalf("wire view %q => %q (%t)", value, low, special)
		}
		json, mode := m.json()
		json0, mode0 := jsonMedia(low)
		if m.rpc() != rpcMedia(low) || m.has(httpplan.CTRawRPC) != isGRPCOrProtobufContentType(low) || json != json0 || mode != mode0 || m.has(httpplan.CTPlainJSON) != plainJSONMedia(low) {
			t.Fatalf("dispatch %q flags %x RPC %d/%d JSON %t %d/%t %d", value, m, m.rpc(), rpcMedia(low), json, mode, json0, mode0)
		}
		head, _, _ := strings.Cut(low, ";")
		for _, v := range []struct {
			bit httpMedia
			yes bool
		}{
			{httpplan.CTForm, strings.Trim(head, " \t") == "application/x-www-form-urlencoded"},
			{httpplan.CTFormPrefix, strings.HasPrefix(low, "application/x-www-form-urlencoded")},
			{httpplan.CTMarkdown, strings.TrimSpace(head) == "text/markdown"},
			{httpplan.CTRawForm, strings.Contains(low, "x-www-form-urlencoded")},
			{httpplan.CTRawJSON, strings.Contains(low, "json")},
			{httpplan.CTImage, strings.HasPrefix(low, "image/")},
			{httpplan.CTText, strings.HasPrefix(low, "text/plain")},
			{httpplan.CTRawHTML, strings.Contains(low, "text/html")},
			{httpplan.CTRawXML, strings.Contains(low, "xml")},
			{httpplan.CTRawDump, strings.Contains(low, "application/sql") || strings.Contains(low, "text/csv")},
			{httpplan.CTMultipartExact, low == "multipart/form-data"},
			{httpplan.CTMultipartParam, strings.HasPrefix(low, "multipart/form-data;")},
			{httpplan.CTMultipartBody, strings.Contains(low, "multipart/form-data") || strings.Contains(low, "multipart/mixed") || strings.Contains(low, "multipart/related") || strings.Contains(low, "multipart/alternative")},
		} {
			if m.has(v.bit) != v.yes {
				t.Fatalf("scope %q %x wanted %v flags %x", value, v.bit, v.yes, m)
			}
		}
	}
	rnd := rand.New(rand.NewSource(3399))
	for _, prefix := range []string{"", "application/", "AppLicatioN/", "text/", " text/", " image/", "image/", "multipart/", "application/ ", "application/\u00a0"} {
		for _, name := range []string{"json", "X-ndjson", "vnd.api+json", "grpc", "grpc+proto", "GRPC-Web-Text+JSON", "grpc-web+json+proto", "connect", "connect+", "connect+json", "proto", "x-protobuf", "markdown", "plain", "alternative", "form-data", "mixed", "x-www-form-urlencoded", "xml", "html", "sql", "csv", "jsonp", "a/abc", "json\u2003"} {
			for _, suffix := range []string{"", ";", " \t; charset=UTF-8", "; foo=\"multipart/related\"", "; foo=application/json", "\v;encoding=x", "\u2002", ";boundary=--" + strings.Repeat("a", 70), ";name=HTTP%20Blob", ";charset=US-ASCII"} {
				check(prefix + name + suffix)
			}
		}
	}
	for n := 0; n < 4096; n++ {
		b := []byte("application/grpc-web-text+json; charset=utf-8")
		for j := 0; j < 1+n%3; j++ {
			b[rnd.Intn(len(b))] = byte(rnd.Intn(128))
		}
		check(string(b))
	}
}

func TestMediaHotPathAllocations(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}}
	for _, value := range []string{"application/json", "application/x-www-form-urlencoded", "aPPliCAtioN/Json; charset=UTF-8", "text/plain"} {
		raw := []byte(value)
		if got := testing.AllocsPerRun(300, func() {
			s, _, _ := b.projectMedia(raw)
			if s == "" {
				panic("empty")
			}
		}); got != 0 {
			t.Fatalf("projection %s allocated %g", value, got)
		}
	}
}
