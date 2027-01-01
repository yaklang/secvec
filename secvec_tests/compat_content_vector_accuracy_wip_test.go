//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"math"
	"testing"
)

func TestContentDescribesRawRegion(t *testing.T) {
	if _, err := secvec.EmbedContent(nil); err == nil {
		t.Fatal("expected empty input error")
	}
	for _, tt := range []struct {
		s    string
		d    int
		want float32
	}{
		{"a", 17, 0}, {"ab", 17, 1}, {"ab", 16, .125}, {"aaab", 16, .10140976},
		{"汉字你好，A！", 5, 4. / 7}, {"汉字你好，A！", 10, 1. / 7}, {"café", 7, .25},
		{"HelloWorld", 32, .1}, {"a_b()", 35, .2}, {"SELECT name FROM books", 56, 1},
		{"\xff\x01", 1, 0}, {"\xff\x01", 80, .5}, {"100%20books", 88, 1},
		{"%61%61%61%61", 92, 0}, {"%61%61%61%61", 94, 1},
	} {
		v, err := secvec.EmbedContent([]byte(tt.s))
		if err != nil || math.Abs(float64(v[tt.d]-tt.want)) > 1e-5 {
			t.Errorf("case %q d%d = %v, want %v (error %v)", tt.s, tt.d, v[tt.d], tt.want, err)
		}
	}
	long := append([]byte("%61"), bytes.Repeat([]byte("a"), 70000)...)
	v, err := secvec.EmbedContent(long)
	if err != nil || v[89] != 1 || v[92] != 0 || v[94] != 0 || v[15] != 1 {
		t.Fatal("incorrect limited region", err)
	}
}
