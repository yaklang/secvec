package secvec

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestAssignmentWireFacts(t *testing.T) {
	check := func(raw []byte) {
		t.Helper()
		var r assignmentRecord
		c := screenAssignmentFields.Read(raw)
		var f ragel.FormPair
		for c.Next(&f, nil) {
			r.observeWire(&f, &c, len(raw))
		}
		want := hppRecordTokens.matches(raw)
		if got := uint64(r.tags|r.tokens|r.wireTags|r.wireTokens) & scalarListMask; got != want {
			t.Fatalf("flags %q %x want %x", raw, got, want)
		}
		hp, over := r.proof(raw)
		if independent, large := hppRecordProof(raw, true); independent != hp || large != over {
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
				(hasPct || hasSemi || hasLines || !independentPlainAssignments(trimScalar(raw), 0))
			if r.needsQueryProof(raw, multi) != expected {
				t.Fatalf("admission %q multi=%t want %t", raw, multi, expected)
			}
		}
	}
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

func (s *httpWireIntegrityState) observeParameterRecord(raw []byte, start int, loc ParamLocation) {
	var record assignmentRecord
	cur := screenAssignmentFields.Read(raw)
	var f ragel.FormPair
	for cur.Next(&f, nil) {
		record.observeWire(&f, &cur, len(raw))
	}
	s.observeProjectedParameters(raw, start, loc, &record)
}

func independentPlainAssignments(s []byte, facts uint64) bool {
	var r assignmentRecord
	r.read(s)
	return r.plain(facts)
}
