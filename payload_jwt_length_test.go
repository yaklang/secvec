package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestB64LengthFromMorphology(t *testing.T) {
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	for _, portable := range []bool{false, true} {
		reader := contractActions(t, portable, ragel.StreamOptions{CollectMorphology: true})
		check := func(text string, want float32) {
			t.Helper()
			contractScan(t, reader, []byte(text), func(a ragel.FlowActions) {
				st, acts := a.Statistics(), a.Results()
				scalars := acts.Scalars()
				form := p.numbers.forms.Project(&scalars, ragel.TrackRaw)
				var row PVec2x
				byteStatistics{stats: &st, form: form}.projectByteStats(len(text), len(text), 0, &row)
				if got := row[DimB64JWTLike]; got != want {
					t.Fatalf("len %d, prefix %.32q: got %g, want %g", len(text), text, got, want)
				}
			})
		}
		for _, ws := range []string{"", " ", "\r\n", "\f\v\t", morphWS, strings.Repeat("\t", 1<<16)} {
			for _, prefix := range []string{"", "BeArEr " + ws} {
				for _, tail := range []string{".", ".x"} {
					for n := 10; n <= 13; n++ {
						token := "eyJ." + strings.Repeat("x", n-4-len(tail)) + tail
						var want float32
						if n >= 12 {
							want = 1
						}
						check(ws+prefix+token+ws, want)
					}
				}
			}
		}
		check("Bearer\teyJ.abcdefg.", 0)
		check("eyJ.abc defg.", 0)
		check("Bearer eyJ.abcdefg. next", 0)
		check("Aa123456789", 0)
		check("Aa1234567890", .90)
		check("Bearer Aa1234567890", 0)
		check("Aa1234567890 ", 0)
	}
}
