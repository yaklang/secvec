package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPSubscribedParameterKeys(t *testing.T) {
	var subscribed parameterKeys
	for id, request := range []string{
		"GET /section/path?a=One&a=Two+Three&bare&x= HTTP/1.1\r\nHost: example.org\r\nOrigin: https://example.org\r\nX-Example: hello\r\nCookie: x=abc; y=test\r\n\r\n",
		"POST /form HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=abc+test&key=1&key=another&y=%20",
		"POST /obj HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"field\":\"a\\u0020b\",\"other\":[123,\"example\"]}",
		"GET /items?" + strings.Repeat("item=value&", 170) + "key=last HTTP/1.1\r\nHost: example.org\r\nX-Trace: " + strings.Repeat("ABCxyz", 800) + "\r\n\r\n",
		"POST /text HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("documents/record ", 191),
		"GET / HTTP/1.1\r\n\r\n", "",
	} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			subscribed.begin()
			raw := []byte(request)
			want := DissectHTTP(raw, nil, FlowMeta{})
			f := dissectHTTPColumns(raw, nil, FlowMeta{}, nil, &subscribed)
			subscribed.complete(f.Params)
			if !reflect.DeepEqual(f, want) {
				t.Fatal("subscribing to lexical keys changed the public dissection")
			}
			if subscribed.separate != 0 {
				t.Fatalf("unbound subscriptions %d", subscribed.separate)
			}
			if subscribed.failed != 0 || (id == 0 || id == 1 || id == 3) && subscribed.framed == 0 {
				t.Fatalf("framed=%d failed=%d", subscribed.framed, subscribed.failed)
			}
			if id == 0 && subscribed.shared == 0 {
				t.Fatal("default dissection did not deliver any joint key rows")
			}
			if len(subscribed.columns.rows) != len(f.Params) {
				t.Fatal("source slots no longer aligned")
			}
			clear(raw)
			for i, p := range f.Params {
				got := subscribed.columns.rows[i]
				var ref vecplan.LexicalKeys
				ref.Collect([]byte(p.Value))
				if (got == nil) != (len(p.Value) == 0) || !slices.Equal(got, ref.Index[:ref.Count]) {
					t.Fatalf("slot %d %s shared=%t want=%d have=%d", i, p.Location, subscribed.sources[i] == keyOnOperand, ref.Count, len(got))
				}
			}
		})
	}
}

func TestHTTPSubscribedValueOwnership(t *testing.T) {
	var b httpParamBatch
	var k parameterKeys
	b.keyPlan = &k
	b.init()
	other := bytes.Repeat([]byte("b"), 8)
	b.addBytes(LocBody, "distinct", "aaaaaaaa", other)
	b.addWholeValue(LocBody, "whole", string(other), other)
	b.addWholeValue(LocPath, "path", "/path", []byte("/path"))
	inputs := [][]byte{other, other, []byte("/path")}
	moveLastTo(inputs, 0)
	moveLastTo(b.slots, 0)
	k.insert(0)
	projectSubscribedRows(t, &b, inputs)
	if k.shared != 2 || k.columns.rows[1] != nil {
		t.Fatal("same-size field treated as identical")
	}
	k.complete([]ParamSlot{{Value: "/path"}, {Value: "aaaaaaaa"}, {Value: "bbbbbbbb"}})
	if k.separate != 1 || slices.Equal(k.columns.rows[1], k.columns.rows[2]) {
		t.Fatal("view identity lost")
	}
}

func TestHTTPSubscribedMissingSource(t *testing.T) {
	var k parameterKeys
	b := httpParamBatch{keyPlan: &k}
	b.init()
	b.addBytes(LocQuery, "n", "value", []byte("value"))
	k.commit(0, ragel.FlowOutput{})
	rows := []ParamSlot{{Value: "value"}}
	k.complete(rows)
	if k.failed != 1 || k.separate != 0 || k.sources[0] != keyMissing || k.columns.rows[0] != nil || !unavailablePayload(rows[0].Vec2x[:]) {
		t.Fatal("failed subscription was reconstructed from source bytes")
	}
}

func TestHTTPSubscribedKeysBeforeOverflowAndPrefix(t *testing.T) {
	var b httpParamBatch
	var k parameterKeys
	b.keyPlan = &k
	b.init()
	content := []byte(strings.Repeat("A mixed field\r\n", 90))
	b.addWholeValue(LocBody, "preview", string(content[:93]), content)
	inputs := [][]byte{content}
	k.sources[0] = keyOnPrefix
	for i := 0; i < 8; i++ {
		v := fmt.Sprintf("id-sample-%d", i)
		inputs = append(inputs, []byte(v))
		b.addWholeValue(LocBody, "values", v, inputs[len(inputs)-1])
	}
	vec := projectSubscribedRows(t, &b, inputs)
	// Retain three ranked operands after their lexical rows have committed.
	const httpOverflowKeep = 3
	var top ragel.RegionTopK
	if err := top.Reset(ragel.RegionSelection{MaxK: httpOverflowKeep}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(vec); i++ {
		top.Offer(i, vec[i][DimNumericPurity])
	}
	before, columns := slices.Clone(b.slots), slices.Clone(k.columns.rows)
	for i, hit := range top.Finish() {
		b.slots[i+1], k.columns.rows[i+1] = before[hit.Index], columns[hit.Index]
	}
	b.slots = b.slots[:1+len(top.Finish())]
	k.trim(len(b.slots))
	if len(b.slots) != 1+httpOverflowKeep || k.shared != 9 {
		t.Fatalf("survivors %d shared %d", len(b.slots), k.shared)
	}
	if vec[0] != EmbedPayload2x(content) {
		t.Fatal("prefix subscription shortened the main coordinate vector")
	}
	values := make([]ParamSlot, len(b.slots))
	for i, s := range b.slots {
		values[i].Value = s.value
	}
	// A second read at score time would observe unrelated data.
	clear(content)
	for i := range values {
		got := k.columns.rows[i]
		var ref vecplan.LexicalKeys
		ref.Collect([]byte(values[i].Value))
		if !slices.Equal(got, ref.Index[:ref.Count]) {
			t.Fatalf("slot %d before scoring", i)
		}
		values[i].Value = "different spelling"
	}
	k.complete(values)
	if k.separate+k.failed != 0 {
		t.Fatalf("late reader %d or failed key %d", k.separate, k.failed)
	}
}

func TestHTTPSubscribedUnspacedAndLiteralSpelling(t *testing.T) {
	var k parameterKeys
	// A padded, unspaced component is treated as a whole operand. The
	// neighbouring conventional assignments have unrelated space semantics.
	source := strings.Repeat("Ab9+", 6) + "YZ=="
	request := "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + source + "&t=abc+123&t=abc 123&bare+word"
	k.begin()
	d := dissectHTTPColumns([]byte(request), nil, FlowMeta{}, nil, &k)
	observed := false
	for i, f := range d.Params {
		if f.Value == source {
			observed = true
			if k.sources[i] != keyUnspaced {
				t.Fatal("missing proof on transformed operand")
			}
		}
		var want vecplan.LexicalKeys
		want.Collect([]byte(f.Value))
		if !slices.Equal(k.columns.rows[i], want.Index[:want.Count]) {
			t.Fatalf("slot %d source %d", i, k.sources[i])
		}
	}
	if k.separate != 0 || !observed {
		t.Fatalf("independent=%d observed=%t", k.separate, observed)
	}
}

// Each test row is an independent published input. The same action sink
// commits its full vector and bounded ordered-prefix subscription. No
// column can acquire bytes at ranking time.
func projectSubscribedRows(t *testing.T, b *httpParamBatch, inputs [][]byte) []PVec2x {
	t.Helper()
	k := b.keyPlan
	k.distinct.reset(len(b.slots))
	p, err := payloadPlans()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]PVec2x, len(b.slots))
	var cur ragel.FlowCursor
	c := &payloadColumn{ordered: true, profile: SensitivityBalanced, actions: p.actions}
	for i, slot := range b.slots {
		key := k.sources[i]
		data := inputs[i]
		width := len(slot.value)
		if key == keyIndependent {
			k.distinct.acquire(i, slot.value)
			k.separate++
			continue
		}
		c.committed = false
		c.projection = projector.Projection{}
		if err := cur.Reset(p.score, plans.FlowPayload, 0, c); err != nil {
			t.Fatal(err)
		}
		if err := cur.ExpectOrderedPrefix(len(data), width); err != nil {
			t.Fatal(err)
		}
		if n, err := cur.Feed(data, true); n != len(data) || err != nil || !c.committed || !c.projection.Complete() {
			t.Fatalf("row %d: consumed %d, %v", i, n, err)
		}
		k.columns.put(i, c.signal.keys.Index[:c.signal.keys.Count])
		k.shared++
		out[i] = PVec2x(c.projection.Vector)
	}
	return out
}
