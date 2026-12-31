//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"github.com/yaklang/secvec/plans"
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
		_, depth := collectDocumentEvents(b, &pb, plans.JSONContainers, math.MaxInt)
		d := json.NewDecoder(bytes.NewReader(b))
		documents := 0
		want := utf8.Valid(b) && depth <= plans.JSONDepthLimit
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
		if i < 0 || len(b)-i < 3 || !plans.ContinuedHeader().Continuation(b[i+2:]) {
			return
		}
		prev := bytes.Clone(b)
		v := make([]byte, min(len(b), int(lim)))
		joined := plans.ContinuedHeader().Read(b, v, int(lim))
		n := joined.End
		if !reflect.DeepEqual(b, prev) {
			t.Fatal("source was modified")
		}
		if n == 0 {
			return
		}
		if n > int(lim) || n+2 > len(b) || string(b[n:n+2]) != "\r\n" || plans.ContinuedHeader().Continuation(b[n+2:]) {
			t.Fatal("bad boundary")
		}
		v = v[:n]
		if joined.Status != 0 || joined.Joins == 0 || (bytes.IndexAny(v, "\r\n") >= 0 || !reflect.DeepEqual(b, prev)) {
			t.Fatal("invalid replacement")
		}
	})
}
