//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestDestinationAuthorityIsNotAProxyIdentity(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, host := range []string{"localhost", "localhost:8080", "LOCALHOST", "localhost.example", "shop.test:8080"} {
		for _, target := range []string{"/catalog", "http://" + host + "/catalog"} {
			raw := []byte("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
			r, err := d.DetectInto(raw, cfg, nil, &w)
			if err != nil || r.Alert || r.Review || r.Incomplete || r.Regions.Stats.TrustHeaders != 0 {
				t.Fatalf("%s %s: %v, alert=%v review=%v trust=%d", host, target, err, r.Alert, r.Review, r.Regions.Stats.TrustHeaders)
			}
		}
	}
	var s httpWireIntegrityState
	s.inspectHostHeader([]byte("shop.test"), false)
	if !s.inspectHostHeader([]byte("localhost"), false) || s.trust&HTTPTrustHostAuthorityConflict == 0 {
		t.Error("lost conflicting authority evidence")
	}
	if _, bad := s.inspectAuthority([]byte("localhost"), true); !bad {
		t.Error("lost proxy override evidence")
	}
}

func TestTokenEvidenceAndWireTrustAreIndependent(t *testing.T) {
	if HTTPBehavior(clsBehAuthTamper) != HTTPBehaviorAuthTamper || HTTPBehaviorAuthTamper == HTTPBehaviorTrustHeaderPoison {
		t.Fatal("token and wire trust evidence share an ordinal")
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","jku":"https://keys.example.test/keys.json"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://keys.example.test/"}`))
	raw := []byte("GET /catalog HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer " + header + "." + claims + ".example\r\n\r\n")
	r, err := d.DetectInto(raw, cfg, nil, &w)
	if err != nil || r.Alert || r.Review || r.Regions.Stats.JWT != JWTRemoteKey || r.Regions.Stats.TrustHeaders != 0 {
		t.Fatalf("reference: err=%v, alert=%t, review=%t, flags=%d", err, r.Alert, r.Review, r.Regions.Stats.JWT)
	}
	r, err = d.DetectInto([]byte("GET / HTTP/1.1\r\nHost: shop.test\r\n\r\n"), cfg, nil, &w)
	if err != nil || r.Regions.Stats.JWT != 0 || r.Evidence.Kind != 0 {
		t.Fatal("workspace retained previous evidence")
	}
}

func TestRPCResourceAndAliasScope(t *testing.T) {
	if !rpcResourceName("//catalog.service.test/products/abc-123") {
		t.Fatal("resource name")
	}
	for _, s := range []string{"//127.0.0.1/products/123", "//localhost/items/123", "//user@catalog.service.test/items/123", "//catalog.service.test/a/../b", "//catalog.service.test/a?next=b"} {
		if rpcResourceName(s) {
			t.Errorf("ambiguous resource %q", s)
		}
	}
	var b httpParamBatch
	var doc strings.Builder
	doc.WriteString("query {")
	for i := 0; i < 24; i++ {
		fmt.Fprintf(&doc, " item%d: statistic%d ", i, i)
	}
	doc.WriteString("}")
	b.dissectGraphQLDocument([]byte(doc.String()), false, 0)
	if b.stats.GraphQLFlags&HTTPGraphQLManyAliases == 0 || b.stats.GraphQLFlags&HTTPGraphQLAliasAmplification != 0 {
		t.Errorf("unrelated fields treated as repeated calls, flags %d", b.stats.GraphQLFlags)
	}
}

func TestSentinelDoesNotCertifyFullInspection(t *testing.T) {
	var b httpParamBatch
	b.stats.OmittedFields = 1
	b.stats.mark(HTTPPayloadLimit)
	b.sweepOmittedSentinel([]byte(`<!doctype html><html><img src="catalog.png"></html>`))
	if b.stats.PaddingBypassHits != 0 || !b.stats.SentinelSwept() || b.stats.VerifiedBusinessRead() || !b.stats.Incomplete {
		t.Fatalf("unexpected coverage: %+v", b.stats)
	}
	b.stats.SentinelCapped = true
	if b.stats.SentinelSwept() || b.stats.VerifiedBusinessRead() {
		t.Fatal("capped tail recorded as complete")
	}
}

func TestVerifiedReadRequiresSelectionCoverage(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection.MinK, cfg.Selection.MaxK, cfg.Selection.ExpandAt = 1, 1, 0
	var w HTTPRegionWorkspace
	defer w.Close()
	raw := []byte("GET /catalog?size=large&color=navy&item=book HTTP/1.1\r\nHost: shop.test\r\n\r\n")
	r, err := d.DetectInto(raw, cfg, nil, &w)
	if err != nil || !r.Regions.SelectionCapped || !r.Incomplete || !r.Regions.Stats.VerifiedBusinessRead() || r.Regions.VerifiedBusinessRead() {
		t.Fatalf("err=%v capped=%t incomplete=%t verified=%t", err, r.Regions.SelectionCapped, r.Incomplete, r.Regions.VerifiedBusinessRead())
	}
	exchange, err := d.AnalyzeExchangeInto(raw, nil, cfg, nil, &w)
	if err != nil || exchange.VerifiedRead || exchange.Request.Coverage.Issues&HTTPSelectionLimit == 0 {
		t.Fatalf("err=%v coverage=%+v verified=%t", err, exchange.Request.Coverage, exchange.VerifiedRead)
	}
}

func TestMultipartDispositionDependsOnContainer(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	const body = "--item,1\r\nContent-Type: text/plain\r\n\r\nitem title\r\n--item,1--\r\n"
	for _, media := range []string{"mixed", "related", "alternative", "form-data"} {
		raw := fmt.Sprintf("POST /batch HTTP/1.1\r\nHost: shop.test\r\nContent-Type: multipart/%s; boundary=\"item,1\"\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body)
		r, err := d.DetectInto([]byte(raw), cfg, nil, &w)
		gap := r.Regions.Stats.Issues&HTTPMultipartFraming != 0
		if err != nil || r.Alert || gap != (media == "form-data") || r.Regions.Stats.PayloadBytes < len("item title") {
			t.Fatalf("%s: err=%v alert=%t framing=%t bytes=%d", media, err, r.Alert, gap, r.Regions.Stats.PayloadBytes)
		}
	}
}
