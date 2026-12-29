//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzJSONContainerFraming(f *testing.F) {
	for _, s := range []string{`{}[]`, `{"a":["a}{b"]}{"a":{}}`, "[]\r\n{}", `{}null`, `[1,][]`, `{}["ok"]{`, strings.Repeat("[", 129) + strings.Repeat("]", 129) + "[]"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		b = trimASCIISpaceBytes(b)
		if len(b) == 0 || len(b) > 4096 || b[0] != '{' && b[0] != '[' {
			return
		}
		var views httpParamViews
		pb := httpParamBatch{regions: &httpRegionBudget{screen: true, decodeBytes: 8192}, views: &views}
		pb.init()
		_, depth := scanJSONLeaves2x(b, nil, "", &pb, new(httpTokenSketch), math.MaxInt, jsonContainers)
		d := json.NewDecoder(bytes.NewReader(b))
		documents := 0
		want := utf8.Valid(b) && depth <= screenJSONDepth
		for want {
			var raw json.RawMessage
			err := d.Decode(&raw)
			if err == io.EOF {
				break
			}
			if err != nil || len(raw) == 0 || raw[0] != '{' && raw[0] != '[' {
				want = false
				break
			}
			documents++
		}
		if (pb.stats.Issues&HTTPJSONFraming == 0) != want || want && documents != pb.stats.JSONRecordBreaks+1 || pb.regions.used > 32*len(b) {
			t.Fatalf("valid=%t docs=%d breaks=%d issues=%#x bytes=%d", want, documents, pb.stats.JSONRecordBreaks, pb.stats.Issues, len(b))
		}
	})
}

func FuzzHeaderUnfold(f *testing.F) {
	for _, b := range []string{"a\r\n beta\r\n\r\n", "aa\r\n\tname\r\nx\r\n", "abc\r\n ", "a\n b\r\n", "a\r\n  b\r\n c\r\n"} {
		f.Add([]byte(b), uint16(128))
	}
	f.Fuzz(func(t *testing.T, b []byte, lim uint16) {
		if len(b) > 32768 {
			return
		}
		i := bytes.IndexByte(b, '\r')
		if i < 0 || len(b)-i < 3 || !startsContinuation(b[i+2:]) {
			return
		}
		n := foldedHeaderSize(b, i, int(lim))
		if n == 0 {
			return
		}
		if n > int(lim) || n+2 > len(b) || string(b[n:n+2]) != "\r\n" || startsContinuation(b[n+2:]) {
			t.Fatal("bad boundary")
		}
		v := make([]byte, n)
		prev := bytes.Clone(b)
		if unfoldHTTPValue(v, b[:n]) && (bytes.IndexAny(v, "\r\n") >= 0 || !reflect.DeepEqual(b, prev)) {
			t.Fatal("invalid replacement")
		}
	})
}
