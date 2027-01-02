package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestScalarRelationAnchors(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			text         string
			sql, listing bool
		}{
			{" OR 17<>22-- ", true, false},
			{"9 AND '4' != 5#", true, false},
			{"having 2 < 4 and 11=2--", true, false},
			{"AS entry WHERE 8=3 OR 42>40--", true, false},
			{"or length(schema()) > 8", true, false},
			{"3 AND left(version(),2)=9", true, false},
			{"or\tfalse--", true, false},
			{"2\vAND\v5=8\v#", true, false},
			{"9\fXOR\f15=6--", true, false},
			{"(25)or(7)>(4)#", true, false},
			{"16' group by 3, 7#", true, false},
			{"5\" order by 4,8--+", true, false},
			{"or left(right(schema(),5),2)<>8", true, false},
			{"A caption or false--", false, false},
			{"or false", false, false},
			{"or\nfalse--", false, false},
			{"2 and 5=\r8#", false, false},
			{"(25)or(7)>(4)", false, false},
			{"(25)or(7)>4)#", false, false},
			{"(x)or(7)>(4)#", false, false},
			{"16' group by 3#", false, false},
			{"16' group by 0,7#", false, false},
			{"16' group by 3,7# note", false, false},
			{"16' group by 3,7", false, false},
			{"x16' group by 3,7#", false, false},
			{"16' group by 3,word#", false, false},
			{"or left(right(name,5),2)<>8", false, false},
			{"where score=9", false, false},
			{"select count(*) from sample where 2=2--", false, false},
			{"A description and 1=2--", false, false},
			{"xAND 2=9--", false, false},
			{"AS tmp where 2=3--", false, false},
			{"AS x WHERE 1=1 OR 2=3", false, false},
			{"AND 1=2-- release", false, false},
			{"OR 42>=", false, false},
			{"AND length(message)>7", false, false},
			{"&& dir D:\\Examples\\*", false, true},
			{"| ls -a /examples/", false, true},
			{"| ls -a", false, false},
			{"example | ls -a /examples", false, false},
			{"& dir notes", false, false},
			{"| dir C:", false, false},
			{"plain", false, false},
		} {
			for _, encoded := range []bool{false, true} {
				input, tr := tc.text, ragel.TrackRaw
				if encoded {
					input = strings.ReplaceAll(url.QueryEscape(input), "+", "%20")
					if input == tc.text {
						continue
					}
					tr = ragel.TrackDecoded
				}
				inputCase.read(t, []byte(input), func(a ragel.FlowActions) {
					sql := namedFlag(t, a, tr, "bound_comparison")
					list := namedFlag(t, a, tr, "bound_listing")
					if sql != tc.sql || list != tc.listing {
						t.Errorf("input %q track %v, comparison=%v listing=%v", input, tr, sql, list)
					}
					if encoded && (namedFlag(t, a, ragel.TrackRaw, "bound_comparison") || namedFlag(t, a, ragel.TrackRaw, "bound_listing")) {
						t.Errorf("raw lane borrowed decoded evidence for %q", input)
					}
				})
			}
		}
	}
}

func FuzzScalarRelationTracks(f *testing.F) {
	for _, s := range []string{" OR 3 = 7--", "as row where 2=4 and 9=5#", "|%20ls%20-a%20%2Fexamples", "menu | other", "a%20or%203%3D4", "~~~~\n OR 8=10--\n~~~~"} {
		f.Add([]byte(s))
	}
	readers := actionInputs(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4096 {
			return
		}
		var baseline [2][2]bool
		for i, reader := range readers {
			reader.read(t, raw, func(a ragel.FlowActions) {
				for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					for j, flag := range []string{"bound_comparison", "bound_listing"} {
						got := namedFlag(t, a, tr, flag)
						if i == 0 {
							baseline[tr][j] = got
						} else if got != baseline[tr][j] {
							t.Fatalf("track %d flag %s differs on reader %d", tr, flag, i)
						}
					}
				}
			})
		}
	})
}
