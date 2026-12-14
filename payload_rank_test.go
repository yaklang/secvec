package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func rankFixture(feature byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVPRNK01"), 184)
	b = le.AppendUint16(b, 1)
	for _, f := range []float64{.25, -.75, 0, 1.25} {
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	b = append(b, 3, feature, 1, 2)
	b = le.AppendUint64(b, math.Float64bits(.5))
	for _, f := range []float64{-1, 1} {
		b = append(b, 255, 0, 0)
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	digest := sha256.Sum256(b)
	return append(b, digest[:]...)
}

func TestPayloadRankFormat(t *testing.T) {
	b := rankFixture(88 + 92)
	m, err := DecodePayloadRankModel(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeHTTPParamModel(b); err == nil {
		t.Fatal("payload model accepted as HTTP")
	}
	b[0] ^= 1
	for _, bad := range [][]byte{nil, b, b[1:], rankFixture(184), embeddedHTTPParam} {
		if v, err := DecodePayloadRankModel(bad); err == nil || v != nil {
			t.Fatal("accepted foreign, malformed or corrupt model")
		}
	}
	clear(b)
	for _, v := range []float32{.5, math.Nextafter32(.5, 1)} {
		var p payloadRankCandidates
		p.current.length = 1
		p.current.x[88+92] = 1
		r, err := p.score(0, m.forest)
		if err != nil || !r.Available || r.Margin != 1.25 || r.Band != 3 || r.Score != sigmoid64(1.25) {
			t.Fatalf("damaged model after clearing input: %+v %v", r, err)
		}
		m2, err := DecodePayloadRankModel(rankFixture(183))
		if err != nil {
			t.Fatal(err)
		}
		p.current.x[183] = v
		r, err = p.score(0, m2.forest)
		if err != nil || v == .5 && (r.Margin != -.75 || r.Band != 1) || v > .5 && (r.Margin != 1.25 || r.Band != 3) {
			t.Fatalf("wrong split or boundary: %+v %v", r, err)
		}
		p.current.x[88+92] = 0
		if _, err = p.score(0, m2.forest); err == nil {
			t.Fatal("accepted absent observation")
		}
	}
}

func TestPayloadRankSinglePassParity(t *testing.T) {
	model, err := DecodePayloadRankModel(rankFixture(88 + 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, get := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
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
			var segments []PayloadStructure
			var cuts int
			_, err = m.DetectPayloadWithStructure(b, ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Sequence: true}, func(v PayloadStructure) {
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
		for _, bad := range []*PayloadRankModel{nil, {}} {
			if r, v, err := m.DetectPayloadWithRank([]byte("a"), bad); err == nil || !r.Incomplete || !r.Review || v.Available {
				t.Fatal("missing model accepted")
			}
		}
	}
}

func TestPayloadRankRetainedWinners(t *testing.T) {
	m, err := DecodePayloadRankModel(rankFixture(87))
	if err != nil {
		t.Fatal(err)
	}
	var d payloadDocument
	var p payloadRankCandidates
	for i := 0; i < 7; i++ {
		x := PayloadStructure{Offset: i * 3, Length: 3}
		x.Lexical[87] = float32(i % 2)
		x.Lexical[88] = .25
		x.Structure.Sequence[92] = 1
		p.observe(i, &x)
		if i == 1 {
			d.plain.result.Evidence.Index = i
		}
		if i == 4 {
			d.source.result.Evidence.Index = i
		}
		p.retain(&d)
	}
	for _, j := range []int{1, 4} {
		r, err := p.score(j, m.forest)
		if err != nil || r.Offset != j*3 || (r.Margin > 0) != (j == 1) {
			t.Fatalf("candidate %d: %+v %v", j, r, err)
		}
	}
	if _, err := p.score(5, m.forest); err == nil {
		t.Fatal("scored unrelated segment")
	}
}

func TestPayloadRankConcurrent(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodePayloadRankModel(rankFixture(88 + 92))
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
				if err != nil || !rank.Available || rank.Score != sigmoid64(1.25) {
					t.Errorf("rank: %+v %v", rank, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
