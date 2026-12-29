package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/secvec"
)

// Compare with the separate wire validation, trim and case-fold operations.
// In particular, a malformed spelling can still be a framing header.
func TestHeaderNameTokenFold(t *testing.T) {
	var buf [48]byte
	check := func(line []byte) {
		t.Helper()
		i, name, folded, valid := headerNameBytes(line, &buf)
		at := bytes.IndexByte(line, ':')
		if i != at || valid != (at > 0 && expectHeaderKey(line[:at])) {
			t.Fatalf("line %q: colon %d (want %d), valid %v", line, i, at, valid)
		}
		if at <= 0 {
			return
		}
		want := bytes.Trim(line[:at], " \t\r\n")
		var low []byte
		if len(want) > len(buf) {
			low = bytes.ToLower(want)
		} else {
			for _, c := range want {
				low = append(low, expectHeaderLower(c))
			}
		}
		if !bytes.Equal(name, want) || !bytes.Equal(folded, low) {
			t.Fatalf("line %q: got %q/%q, want %q/%q", line, name, folded, want, low)
		}
	}
	for _, l := range []string{"", "Unfinished", ": V", " : V", " HoST \t: x", "Content-Length : 5", "Transfer-Encoding\r: x", "A-Ä: b", "X-Header: x:y"} {
		check([]byte(l))
	}
	for _, n := range []int{0, 1, 45, 46, 47, 48, 49, 64} {
		line := append(bytes.Repeat([]byte{'X'}, n), 0, ':', 'V', ':')
		for c := 0; c < 256; c++ {
			line[n] = byte(c)
			check(line)
		}
	}
}

func TestHTTPProtocolCacheEarlyOrigin(t *testing.T) {
	const host = "oast.example"
	raw := []byte("GET /api HTTP/1.1\r\nOrigin: https://" + host + "\r\nOrigin: https://" + host + "\r\n\r\n")
	var ws secvec.FlowWorkspace
	for range 2 {
		fd := secvec.DissectHTTPInto(raw, nil, &ws)
		st := ws.ScanStats()
		if len(fd.Params) != 2 || st.ProtocolCalls != 2 || st.ProtocolRegions != 3 || st.ProtocolBytes != 4+2*len(host) {
			t.Fatalf("duplicate origin: %d fields, stats %+v", len(fd.Params), st)
		}
	}
}
