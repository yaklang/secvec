package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestTransferChunkPrefixContract(t *testing.T) {
	for _, tc := range []struct {
		wire  string
		limit int
		want  string
		micro int
		ok    bool
	}{
		{"", 8, "", 0, false},
		{"0\r\n", 8, "", 0, true},
		{"2\r\n", 8, "", 1, true},
		{"2\r\nhi\r\n1\r\n!\r\n0\r\n\r\n", 3, "hi!", 2, true},
		{"2\r\nhi\r\n1\r\n!\r\n0\r\n\r\n", 2, "hi", 2, true},
		{"4\r\nabc", 6, "abc", 0, true},
		{"2;size=\"two; 2\"\r\nhi\r\nzz\r\n", 3, "hi", 1, true},
		{" \t\r\n3\nred\n0\n", 8, "red", 1, true},
		{"8000000000000000\r\n", 8, "", 0, false},
	} {
		v := plans.ReadChunks([]byte(tc.wire), tc.limit, nil)
		got, micro, ok := v.Prefix, v.Micro, v.Available
		if string(got) != tc.want || micro != tc.micro || ok != tc.ok {
			t.Errorf("%q: %q/%d/%t", tc.wire, got, micro, ok)
		}
	}
}

func TestTransferChunkFrameProjection(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want secvec.HTTPScanIssue
	}{
		{"2\r\nhi\r\n0\r\n\r\n", 0},
		{"2\r\nhi\r\n1\r\n!\r\n0\r\n\r\n", secvec.HTTPBodyDecodeLimit},
		{"2\r\nhi\r\n1\r\n", secvec.HTTPChunkFraming | secvec.HTTPBodyDecodeLimit},
		{"2\r\nhi\r\n0\r\n", secvec.HTTPChunkFraming},
		{"3\r\nh", secvec.HTTPChunkFraming},
		{"2\r\nhi0\r\n\r\n", secvec.HTTPChunkFraming},
	} {
		v := secvec.ObserveHTTPChunks([]byte(tc.wire), 2, 0)
		data, ok := v.Prefix, v.Available
		if !ok || len(data) > 2 || v.Stats.Issues != tc.want {
			t.Errorf("%q: %q/%t issues %v, want %v", tc.wire, data, ok, v.Stats.Issues, tc.want)
		}
	}
}

func TestTrailerIdentityUsesCompleteNames(t *testing.T) {
	allowed := 0
	for id := uint16(1); plans.RequestHeaderPlan().Name(id) != ""; id++ {
		name := plans.RequestHeaderPlan().Name(id)
		if !plans.ForbiddenTrailer(id) {
			allowed++
		}
		key := []byte(name)
		if info := plans.RequestHeaderPlan().Identify(key); info.ID != id || plans.ForbiddenTrailer(id) != plans.ForbiddenTrailerName(key) {
			t.Errorf("inconsistent identity for %q", name)
		}
	}
	if allowed == 0 {
		t.Fatal("no ordinary names left")
	}
	for _, key := range []string{"Host", "cOoKie", "tE", "Content-Length", "X-REAL-IP"} {
		if !plans.ForbiddenTrailerName([]byte(key)) {
			t.Errorf("missing %s", key)
		}
	}
	for _, key := range []string{"Date", "Accept", "Via", "Keep-Alive", "X-Request", "Accept-Language", "Host:extra", "TE ", "", "Host\x00"} {
		if plans.ForbiddenTrailerName([]byte(key)) {
			t.Errorf("unexpected %s", key)
		}
	}
}
