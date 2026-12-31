package secvec

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func argumentContractWireCases(check func([]byte)) {
	for _, s := range []string{"", "  city=one&name=two  ", "   ", " city=1&   ", "  &city=two", " role=a,b&name=x    ", " name=one&Name=two\\n", "\\rlabel=xx%2 \\n", "  page=2&sort=desc& ", strings.Repeat(" ", 65537) + "name=one&name=two  ", "k=a+b&sort=asc&filter=%2F", "name=%2", "name=%2&next=abc", "pair=%30&k=%2C", "name=ab&Name=cd", "items[0]=0&items[1]=1", "q==a&b=+", "%2=3", "k=%2=3", "  city=深 圳  ", "a=%2F+b&&c=d", "k=1&", strings.Repeat("x=1&", 33), strings.Repeat("a", 65537) + "=b&name=x"} {
		check([]byte(s))
	}
	rng := rand.New(rand.NewSource(4140))
	chars := []byte("%2aAbB===019_&3+; \r\n\x00\xff,./[x]")
	for n := 0; n < 4000; n++ {
		b := make([]byte, rng.Intn(128))
		for j := range b {
			b[j] = chars[rng.Intn(len(chars))]
		}
		check(b)
	}
}

// The transport-level observation is independent of the decision to
// request a structured query proof. Check it even when the policy has
// not yet subscribed to the collection.
func TestArgumentContractAssignmentEdges(t *testing.T) {
	argumentContractWireCases(func(raw []byte) {
		t.Helper()
		var record assignmentRecord
		c := screenAssignmentFields.Read(raw)
		var pair ragel.FormPair
		for c.Next(&pair, nil) {
			record.observe(&pair, c.Assignment(), len(raw))
			edges := c.AssignmentEdges()
			record.wireTags |= edges.Tags
			record.wireTokens |= uint16(edges.EndTokens)
		}
		want := hppRecordTokens.matches(raw)
		if got := uint64(record.tags|record.tokens|record.wireTags|record.wireTokens) & scalarListMask; got != want {
			t.Fatalf("flags %q %x want %x", raw, got, want)
		}
		// A second, independent fixture is the canonical component.
		var canonical assignmentRecord
		trimmed := trimScalar(raw)
		canonical.read(trimmed)
		hp, over := canonical.proof(trimmed)
		if independent, large := hppRecordProofMode(raw, true, false); independent != hp || large != over {
			t.Fatalf("wire %q projected %+v %t isolated %+v %t", raw, hp, over, independent, large)
		}
	})
}

func TestAssignmentWireFacts(t *testing.T) {
	var session FieldSession
	argumentContractWireCases(func(raw []byte) {
		t.Helper()
		argumentContractFeed(t, &session, plans.FlowQuery, raw)
		obs := captureArgumentAssignments(plans.FlowQuery, raw)
		flags, hp, over, known := obs.assignmentFacts()
		if !known {
			t.Fatalf("uncommitted assignment width %d", len(raw))
		}
		if want := hppRecordTokens.matches(raw); flags&scalarListMask != want {
			t.Fatalf("flags %q %x want %x", raw, flags, want)
		}
		if independent, large := hppRecordProofMode(raw, true, false); independent != hp || large != over {
			t.Fatalf("wire %q projected %+v %t isolated %+v %t", raw, hp, over, independent, large)
		}
		if len(raw) > maxProofBytes {
			return
		}
		hasPct := bytes.IndexByte(raw, '%') >= 0
		hasSemi := bytes.IndexByte(raw, ';') >= 0
		hasLines := bytes.IndexAny(raw, "\r\n") >= 0
		hasComma := bytes.IndexByte(raw, ',') >= 0
		hasSep := bytes.IndexByte(raw, '&') >= 0
		for i := 0; i+2 < len(raw); i++ {
			if raw[i] == '%' && bytes.IndexByte([]byte("023"), raw[i+1]) >= 0 {
				hasSep = true
			}
		}
		for _, multi := range []bool{false, true} {
			expected := (multi || hasSemi || hasComma || hasLines || hasPct && hasSep) &&
				(hasPct || hasSemi || hasLines || !argumentPlainReference(trimScalar(raw)))
			if obs.queryProofRequired(multi) != expected {
				t.Fatalf("admission %q multi=%t want %t", raw, multi, expected)
			}
		}
	})
}

func TestAssignmentExclusionUsesOnlyHints(t *testing.T) {
	for _, s := range []string{"page=2&sort=desc", "key=name=value", "a=1&b=2&c=3", "abc=+&def=%2f"} {
		if !independentPlainAssignments([]byte(s), 0) {
			t.Fatalf("exclusion missed %q", s)
		}
	}
	for _, s := range []string{"Page=1&pAge=2", "p[]=2&p[]=4", "sort=asc&ROLE=a,b", "page=1&_method=read", "num=4&Content-Length=2", "a+b=c&x=y", "%61=b&foo=bar"} {
		if independentPlainAssignments([]byte(s), 0) {
			t.Fatalf("excluded %q", s)
		}
	}
	var r assignmentRecord
	raw := []byte("item=coffee&second=tea")
	r.read(raw)
	r.fields[1].hash = r.fields[0].hash
	if r.plain(0) || r.compare(raw, true, 1<<hppAmp|1<<hppEq, false).family != "" {
		t.Fatal("a hash collision must require comparison and cannot establish identity")
	}
}

func independentPlainAssignments(s []byte, facts uint64) bool {
	var r assignmentRecord
	r.read(s)
	return r.plain(facts)
}

// Independent oracle for query admission. It uses literal key comparisons,
// never the production assignment table or its fingerprints.
func argumentPlainReference(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	seen := make(map[string]bool)
	for len(raw) > 0 {
		if len(seen) == 32 {
			return false
		}
		var pair, key, value []byte
		pair, raw, _ = bytes.Cut(raw, []byte("&"))
		var equal bool
		key, value, equal = bytes.Cut(pair, []byte("="))
		if !equal || len(key) == 0 || len(key) > 48 {
			return true
		}
		for _, b := range key {
			if !(b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '_' || b == '-') {
				return false
			}
		}
		name := strings.ToLower(string(key))
		switch name {
		case "_method", "http_method", "x-http-method-override", "content-length", "content_length":
			return false
		case "role", "roles", "user_role", "access_level":
			if bytes.IndexAny(value, ",%") >= 0 {
				return false
			}
		}
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func TestArgumentContractAuthorityForms(t *testing.T) {
	for _, tc := range []struct {
		input           string
		alert, fallback httpWireAlertKind
	}{
		{"role=admin,guest", wireAlertHPP, wireAlertNone},
		{"a=1&role=reader%2Croot", wireAlertHPP, wireAlertNone},
		{"a=1&role=reader,guest", wireAlertNone, wireAlertNone},
		{"roleset=root,reader", wireAlertNone, wireAlertNone},
		{"tag=%u002F", wireAlertNone, wireAlertSmuggling},
	} {
		for _, kind := range []ragel.FlowKind{plans.FlowQuery, plans.FlowForm} {
			data := []byte(tc.input)
			facts := captureArgumentAssignments(kind, data)
			clear(data)
			a, b, ok := facts.assignmentWireEvidence()
			if !ok || a != tc.alert || b != tc.fallback {
				t.Errorf("%q kind %d: %v %v %t", tc.input, kind, a, b, ok)
			}
		}
	}
}
