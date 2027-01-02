//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestPayloadRankSinglePassParity(t *testing.T) {
	model, err := secvec.DecodePayloadRankModel(rankFixture(88 + 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, get := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		multi, limited := false, false
		for _, b := range [][]byte{
			nil, []byte("a"), []byte("a \x00\xff"), []byte("query%20text%2Bresult"),
			[]byte(strings.Repeat("x", 38000)),
			[]byte(strings.Repeat("() ", 4000)),
			[]byte(strings.Repeat("~~~\ngreet(input, param)\n~~~\n\n", 500)),
			[]byte(strings.Repeat("前半段 *text* 42\n\n", 1024) + "\n\n<article>ok</article>"),
		} {
			original := bytes.Clone(b)
			want, err := m.DetectPayload(b)
			if err != nil {
				t.Fatal(err)
			}
			var segments []secvec.PayloadStructure
			var cuts int
			_, err = m.DetectPayloadWithStructure(b, ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Sequence: true}, func(v secvec.PayloadStructure) {
				segments = append(segments, v)
				if v.Structure.Limited() {
					cuts++
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			got, rank, err := m.DetectPayloadWithRank(b, model)
			if err != nil || !reflect.DeepEqual(got, want) || !bytes.Equal(original, b) || rank.Available != (len(b) > 0) || rank.Limited != cuts {
				t.Fatalf("payload parity, bytes=%d rank=%+v err=%v", len(b), rank, err)
			}
			if !rank.Available {
				continue
			}
			v := segments[want.Evidence.Index]
			margin := 1.25
			if v.Structure.Sequence[16] <= .5 {
				margin = -.75
			}
			if rank.Margin != margin || rank.Index != want.Evidence.Index || rank.WinnerLimited != v.Structure.Limited() || rank.Offset != v.Offset || rank.Length != v.Length {
				t.Fatalf("wrong winner for %d bytes: %+v", len(b), rank)
			}
			multi = multi || len(segments) > 1
			limited = limited || cuts > 0
		}
		if !multi || !limited {
			t.Fatal("missing segmented or limited test case")
		}
		for _, bad := range []*secvec.PayloadRankModel{nil, {}} {
			if r, v, err := m.DetectPayloadWithRank([]byte("a"), bad); err == nil || !r.Incomplete || !r.Review || v.Available {
				t.Fatal("missing model accepted")
			}
		}
	}
}

func TestPayloadRankConcurrent(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	r, err := secvec.DecodePayloadRankModel(rankFixture(88 + 92))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 32; j++ {
				_, rank, err := m.DetectPayloadWithRank([]byte("Subject, number 437"), r)
				if err != nil || !rank.Available || rank.Score != 1/(1+math.Exp(-1.25)) {
					t.Errorf("rank: %+v %v", rank, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
