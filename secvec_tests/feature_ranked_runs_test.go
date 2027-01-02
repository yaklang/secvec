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

// Identical fields occupy a shared physical slot but vote independently.
// A change in the release order of scalar and batched fields can move
// global means by a single bit even with correct per-field vectors.
func TestRankedRunOrder(t *testing.T) {
	m, err := sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	var w sv.HTTPRegionWorkspace
	tail := []string{"blueberries%20are%20ripe", "a.b.x.y.z", "very+good+day", "72", "port.a.b", "71.0", "green", "24"}
	for _, mode := range []string{"query", "form", "cookie"} {
		for _, n := range []int{102, 123} {
			for _, run := range []int{1, 7, 10, 72} {
				fields := make([]string, n)
				for i := range fields {
					value := tail[i%len(tail)]
					if i < run {
						value = "abc%20word"
						if mode == "cookie" {
							value = "abc word"
						}
					}
					fields[i] = "f" + strconv.Itoa(i) + "=" + value
				}
				q := strings.Join(fields, "&")
				msg := "GET /items?" + q + " HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
				switch mode {
				case "form":
					msg = "POST /items HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(q)) + "\r\n\r\n" + q
				case "cookie":
					msg = "GET /items HTTP/1.1\r\nHost: test.invalid\r\nCookie: " + strings.Join(fields, "; ") + "\r\n\r\n"
				}
				r, err := m.InspectValuesInto([]byte(msg), cfg, nil, &w)
				if err != nil {
					t.Fatal(err)
				}
				var blocks [5][]byte
				add := func(index int, v []float32) {
					for _, x := range v {
						blocks[index] = binary.LittleEndian.AppendUint32(blocks[index], math.Float32bits(x))
					}
				}
				str := func(v string) {
					blocks[2] = binary.LittleEndian.AppendUint32(blocks[2], uint32(len(v)))
					blocks[2] = append(blocks[2], v...)
				}
				add(0, r.Vector[:128])
				add(1, r.Vector[128:])
				for _, f := range r.Regions.Fields {
					blocks[2] = binary.LittleEndian.AppendUint32(blocks[2], uint32(f.Index))
					str(string(f.Location))
					str(f.Name)
					var id uint32
					if f.Identifier {
						id = 1
					}
					blocks[2] = binary.LittleEndian.AppendUint32(blocks[2], id)
					add(2, []float32{f.Rank})
					add(3, f.Vector[:])
				}
				for _, v := range r.Values {
					add(4, v[:])
				}
				for _, b := range blocks {
					sum := sha256.Sum256(b)
					h.Write(sum[:])
				}
			}
		}
	}
	// Frozen 94ab1ff/1436989, five independent block hashes per message.
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "c7d4e69fa718dd1fcace447f8778595c0f60f6bf2dd94c570f363e10458ae5af" {
		t.Fatalf("changed global, pooled, rank, parameter or value coordinates %s", got)
	}
}
