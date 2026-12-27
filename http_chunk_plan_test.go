package secvec

import (
	"testing"

	"github.com/yaklang/secvec/internal/httpplan"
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
		got, micro, ok := decodeChunkedHTTPBody([]byte(tc.wire), tc.limit)
		if string(got) != tc.want || micro != tc.micro || ok != tc.ok {
			t.Errorf("%q: %q/%d/%t", tc.wire, got, micro, ok)
		}
	}
}

func TestTransferChunkFrameProjection(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want HTTPScanIssue
	}{
		{"2\r\nhi\r\n0\r\n\r\n", 0},
		{"2\r\nhi\r\n1\r\n!\r\n0\r\n\r\n", HTTPBodyDecodeLimit},
		{"2\r\nhi\r\n1\r\n", HTTPChunkFraming | HTTPBodyDecodeLimit},
		{"2\r\nhi\r\n0\r\n", HTTPChunkFraming},
		{"3\r\nh", HTTPChunkFraming},
		{"2\r\nhi0\r\n\r\n", HTTPChunkFraming},
	} {
		var b httpParamBatch
		b.init()
		data, _, ok := readHTTPChunks([]byte(tc.wire), 2, &b)
		if !ok || len(data) > 2 || b.stats.Issues != tc.want {
			t.Errorf("%q: %q/%t issues %v, want %v", tc.wire, data, ok, b.stats.Issues, tc.want)
		}
	}
}

func TestTrailerIdentityUsesCompleteNames(t *testing.T) {
	allowed := 0
	for id := uint16(1); httpplan.RequestHeaderPlan().Name(id) != ""; id++ {
		name := httpplan.RequestHeaderPlan().Name(id)
		if !forbiddenTrailer(id) {
			allowed++
		}
		key := []byte(name)
		if info := httpplan.RequestHeaderPlan().Identify(key); info.ID != id || forbiddenTrailer(id) != isForbiddenChunkTrailerKey(key) {
			t.Errorf("inconsistent identity for %q", name)
		}
	}
	if allowed == 0 {
		t.Fatal("no ordinary names left")
	}
	for _, key := range []string{"Host", "cOoKie", "tE", "Content-Length", "X-REAL-IP"} {
		if !isForbiddenChunkTrailerKey([]byte(key)) {
			t.Errorf("missing %s", key)
		}
	}
	for _, key := range []string{"Date", "Accept", "Via", "Keep-Alive", "X-Request", "Accept-Language", "Host:extra", "TE ", "", "Host\x00"} {
		if isForbiddenChunkTrailerKey([]byte(key)) {
			t.Errorf("unexpected %s", key)
		}
	}
}
