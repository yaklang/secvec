//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Hashes of independently projected value rows from 94ab1ff/1436989.
// Include the count for each request so an empty window or slot loss
// cannot be disguised by comparing only the retained intersection.
func TestHTTPValueFacts(t *testing.T) {
	model, err := sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	var zero sv.HTTPValueFacts
	sentinel := sv.HTTPValueVector{1}
	if zero.ProjectInto(&sentinel) || sentinel[0] != 1 {
		t.Fatal("absent fact changed destination")
	}
	h := sha256.New()
	for _, data := range []string{
		"q=blue+ball", "memo=red%20box", "name=warm+days&topic=red%20rose&page=17", "note=blue%20green&item=red+ball&ts=2024",
		"mode=x(y)&x=22&f=1234.3", "q=red+blue&limit=10&q=red+blue", "title=one%20two%20three",
		"multi=ab%20CD&encoded=20%2520x%20y&title=a+b", "text=amber+sky&" + strings.Repeat("key=19&", 45) + "size=11",
		"empty=&bare&case%2Fname=green&year=19",
	} {
		for _, msg := range []string{
			"GET /items?" + data + " HTTP/1.1\r\nHost: test.invalid\r\n\r\n",
			"POST /items HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n" + data,
		} {
			src := []byte(msg)
			r, obs, err := model.InspectValueFactsInto(src, cfg, nil, &w)
			if err != nil || len(obs) != len(r.Values) || len(obs) != len(r.Regions.Fields) {
				t.Fatalf("missing ranked observations %d/%d %v", len(obs), len(r.Values), err)
			}
			for i := range obs {
				if n, ok := obs[i].Index(); !ok || n != r.Regions.Fields[i].Index {
					t.Fatalf("stale retained field %d", i)
				}
			}
			facts := append([]sv.HTTPValueFacts(nil), obs...)
			values := append([]sv.HTTPValueVector(nil), r.Values...)
			clear(src)
			if _, _, err := model.InspectValueFactsInto([]byte("GET /?reused=3 HTTP/1.1\r\nHost: test.invalid\r\n\r\n"), cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
			var got sv.HTTPValueVector
			for i := len(facts) - 1; i >= 0; i-- {
				if !facts[i].ProjectInto(&got) {
					t.Fatal("invalid snapshot")
				}
				for j, x := range got {
					if math.Float32bits(x) != math.Float32bits(values[i][j]) {
						t.Fatalf("detached field %d dimension %d", i, j)
					}
				}
			}
			var bits []byte
			for _, v := range values {
				for _, x := range v {
					bits = binary.LittleEndian.AppendUint32(bits, math.Float32bits(x))
				}
			}
			sum := sha256.Sum256(bits)
			h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(values))))
			h.Write(sum[:])
		}
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "81a4416856dcb607376502f9d1b370ee9575f71bbbcbeba1079199db2fc25063" {
		t.Fatal("frozen value dimensions", got)
	}
}
