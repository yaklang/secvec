package secvec_tests

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans"
)

// Compare the combined declaration to the original per-consumer
// semantics. Mixed case and parameter values belong to the wire view.
func TestProjectedMediaParity(t *testing.T) {
	check := func(value string) {
		raw := []byte(value)
		low, m, special := plans.ReadMedia(raw, nil).Values()
		want := strings.ToLower(value)
		if len(raw) <= 64 {
			a := bytes.Clone(raw)
			for i, b := range a {
				a[i] = expectHeaderLower(b)
			}
			want = string(a)
		}
		if string(raw) != value || low != want || special != headerValueDelimiters.Contains(raw) {
			t.Fatalf("wire view %q => %q (%t)", value, low, special)
		}
		json, mode := m.JSON()
		json0, mode0 := referenceJSONMedia(low)
		if m.RPC() != referenceRPCMedia(low) || m.Has(plans.CTRawRPC) != referenceRawRPC(low) || json != json0 || mode != mode0 || m.Has(plans.CTPlainJSON) != referencePlainJSON(low) {
			t.Fatalf("dispatch %q flags %x RPC %d/%d JSON %t %d/%t %d", value, m, m.RPC(), referenceRPCMedia(low), json, mode, json0, mode0)
		}
		head, _, _ := strings.Cut(low, ";")
		for _, v := range []struct {
			bit plans.MediaType
			yes bool
		}{
			{plans.CTForm, strings.Trim(head, " \t") == "application/x-www-form-urlencoded"},
			{plans.CTFormPrefix, strings.HasPrefix(low, "application/x-www-form-urlencoded")},
			{plans.CTMarkdown, strings.TrimSpace(head) == "text/markdown"},
			{plans.CTRawForm, strings.Contains(low, "x-www-form-urlencoded")},
			{plans.CTRawJSON, strings.Contains(low, "json")},
			{plans.CTImage, strings.HasPrefix(low, "image/")},
			{plans.CTText, strings.HasPrefix(low, "text/plain")},
			{plans.CTRawHTML, strings.Contains(low, "text/html")},
			{plans.CTRawXML, strings.Contains(low, "xml")},
			{plans.CTRawDump, strings.Contains(low, "application/sql") || strings.Contains(low, "text/csv")},
			{plans.CTMultipartExact, low == "multipart/form-data"},
			{plans.CTMultipartParam, strings.HasPrefix(low, "multipart/form-data;")},
			{plans.CTMultipartBody, strings.Contains(low, "multipart/form-data") || strings.Contains(low, "multipart/mixed") || strings.Contains(low, "multipart/related") || strings.Contains(low, "multipart/alternative")},
		} {
			if m.Has(v.bit) != v.yes {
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
	var storage [64]byte
	for _, value := range []string{"application/json", "application/x-www-form-urlencoded", "aPPliCAtioN/Json; charset=UTF-8", "text/plain"} {
		raw := []byte(value)
		if got := testing.AllocsPerRun(300, func() {
			s, _, _ := plans.ReadMedia(raw, storage[:]).Values()
			if s == "" {
				panic("empty")
			}
		}); got != 0 {
			t.Fatalf("projection %s allocated %g", value, got)
		}
	}
}
