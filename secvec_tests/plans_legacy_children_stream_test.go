package secvec_tests

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Record positions as the fixture is written. Equal spellings in different
// members, empty values and repeated keys have separate byte ownership.
type legacyChildSpan struct {
	role   ragel.Role
	lo, hi int
}
type legacyChildDoc struct {
	data  string
	spans []legacyChildSpan
}

func (d *legacyChildDoc) add(role ragel.Role, text string) {
	d.spans = append(d.spans, legacyChildSpan{role, len(d.data), len(d.data) + len(text)})
	d.data += text
}
func (d *legacyChildDoc) quote(role ragel.Role, spelling string) {
	d.data += "\""
	d.add(role, spelling)
	d.data += "\""
}

type legacyChildDirection struct {
	name, start string
	plan        *ragel.MachinePlan
}

func legacyChildDirections() []legacyChildDirection {
	return []legacyChildDirection{
		{"request", "POST /notes HTTP/1.1\r\n", plans.Request()},
		{"response", "HTTP/1.1 200 OK\r\n", plans.Response()},
	}
}

type legacyChildFrame struct {
	dir  legacyChildDirection
	wire string
	base int
	pos  []int
}

// pos maps each payload octet to its physical address in the larger stream.
// The mapping is constructed before the parser receives any bytes.
func (dir legacyChildDirection) frame(t *testing.T, media, data string, breaks []int) legacyChildFrame {
	t.Helper()
	f := legacyChildFrame{dir: dir, wire: dir.start + "Content-Type: " + media + "\r\n", base: 271, pos: make([]int, len(data)+1)}
	appendRun := func(lo, hi int) {
		for i := lo; i <= hi; i++ {
			f.pos[i] = f.base + len(f.wire) + i - lo
		}
		f.wire += data[lo:hi]
	}
	if breaks == nil {
		f.wire += fmt.Sprintf("Content-Length: %d\r\n\r\n", len(data))
		appendRun(0, len(data))
		return f
	}
	f.wire += "Transfer-Encoding: chunked\r\n\r\n"
	from := 0
	for _, end := range append(append([]int(nil), breaks...), len(data)) {
		if end <= from || end > len(data) {
			t.Fatalf("invalid fixture run [%d,%d)", from, end)
		}
		f.wire += fmt.Sprintf("%x\r\n", end-from)
		appendRun(from, end)
		f.wire += "\r\n"
		from = end
	}
	f.wire += "0\r\nCheck: done\r\n\r\n"
	return f
}

func legacyChildRole(role ragel.Role) bool {
	switch role {
	case plans.JSONName, plans.JSONString, plans.JSONLiteral, plans.PartName, plans.PartHeader, plans.PartData:
		return true
	}
	return false
}

type legacyChildTrace struct {
	fields []ragel.MachineField
	status ragel.GrammarStatus
}

func (f legacyChildFrame) read(t *testing.T, c *ragel.MachineCursor, suffix string, cuts ...int) legacyChildTrace {
	t.Helper()
	var trace legacyChildTrace
	if err := c.Reset(f.dir.plan, f.base, func(v ragel.MachineField) {
		if legacyChildRole(v.Role) {
			trace.fields = append(trace.fields, v)
		}
	}); err != nil {
		t.Fatal(err)
	}
	all := f.wire + suffix
	buf := make([]byte, len(all))
	at := 0
	for j := 0; j <= len(cuts) && !c.Done(); j++ {
		last := j == len(cuts)
		end := len(all)
		if !last {
			end = cuts[j]
		}
		b := buf[:copy(buf, all[at:end])]
		n, err := c.Feed(b, last)
		clear(b)
		if err != nil || n != min(end, len(f.wire))-at || n < len(b) && !c.Done() {
			t.Fatalf("feed [%d,%d) returned %d, err %v, message ends at %d", at, end, n, err, len(f.wire))
		}
		at += n
	}
	trace.status = c.Status()
	if !c.Done() || at != len(f.wire) || c.Offset() != f.base+at || c.Stats().Consumed != at || all[at:] != suffix {
		t.Fatalf("end=%d offset=%d done=%t, want %d bytes at %d", at, c.Offset(), c.Done(), len(f.wire), f.base)
	}
	for i, v := range trace.fields {
		if v.RawStart < f.pos[0] || v.RawEnd < v.RawStart || v.RawEnd > f.pos[len(f.pos)-1] {
			t.Fatalf("child %d role %d outside entity: [%d,%d)", i, v.Role, v.RawStart, v.RawEnd)
		}
	}
	return trace
}

func (f legacyChildFrame) cuts(t *testing.T) legacyChildTrace {
	t.Helper()
	const nextDoc = "{\"next\":17}"
	next := f.dir.frame(t, "application/json", nextDoc, nil)
	next.base += len(f.wire)
	for i := range next.pos {
		next.pos[i] += len(f.wire)
	}
	var c ragel.MachineCursor
	want := f.read(t, &c, next.wire)
	// Parse the untouched suffix with the same cursor and a new origin.
	after := next.read(t, &c, "", 1, len(next.wire)-1)
	if after.status != 0 || len(after.fields) != 2 || after.fields[0].Role != plans.JSONName || after.fields[1].Role != plans.JSONLiteral ||
		after.fields[0].RawStart != next.pos[2] || after.fields[0].RawEnd != next.pos[6] || after.fields[1].RawStart != next.pos[8] || after.fields[1].RawEnd != next.pos[10] {
		t.Fatalf("following message: status %d, children %d at origin %d", after.status, len(after.fields), next.base)
	}
	same := func(cuts ...int) {
		got := f.read(t, &c, next.wire, cuts...)
		if got.status != want.status || len(got.fields) != len(want.fields) {
			t.Fatalf("cuts %v: status %d/%d child count %d/%d", cuts, got.status, want.status, len(got.fields), len(want.fields))
		}
		for i, v := range got.fields {
			if !reflect.DeepEqual(v, want.fields[i]) {
				t.Fatalf("cuts %v: child %d role %d changed", cuts, i, v.Role)
			}
		}
	}
	for i := 0; i <= len(f.wire)+1; i++ {
		same(i, i)
	}
	one := make([]int, len(f.wire))
	for i := range one {
		one[i] = i + 1
	}
	same(one...)
	rng := rand.New(rand.NewSource(812))
	for range 8 {
		var cuts []int
		for i := 0; i < len(f.wire); i += 1 + rng.Intn(9) {
			cuts = append(cuts, i)
		}
		same(cuts...)
	}
	return want
}

func (f legacyChildFrame) match(t *testing.T, d legacyChildDoc, x legacyChildTrace) {
	t.Helper()
	if len(x.fields) != len(d.spans) {
		t.Fatalf("got %d children, want %d, status %d", len(x.fields), len(d.spans), x.status)
	}
	for i, w := range d.spans {
		v := x.fields[i]
		lo, hi := f.pos[w.lo], f.pos[w.lo]
		if w.hi > w.lo {
			hi = f.pos[w.hi-1] + 1
		}
		raw := d.data[w.lo:w.hi]
		if v.Role != w.role || v.RawStart != lo || v.RawEnd != hi || v.Raw.Bytes != len(raw) || v.Discontinuous != (hi-lo != len(raw)) ||
			v.Raw.Mask != ragel.BuildByteSetMask(raw) {
			t.Fatalf("child %d: role %d [%d,%d) bytes %d gap %v, want role %d [%d,%d) bytes %d", i, v.Role, v.RawStart, v.RawEnd, v.Raw.Bytes, v.Discontinuous, w.role, lo, hi, len(raw))
		}
	}
}
