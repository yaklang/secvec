package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeScalarMemberProof(t *testing.T) {
	o := morpheme.NewWorkspace()
	const safe = `{"layout":{"constructor":"Theme","prototype":"rev3","items":[{"label":"Plain label"}]}}`
	for _, v := range []string{safe, `{"config":{"prototype":"style" }}`, `{"prototype":"v10","items":[{"n":"Red"},{"n":"Blue"}]}`} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON} {
			raw := v
			if mode == morpheme.ModeForm || mode == morpheme.ModeQuery {
				raw = url.QueryEscape(v)
			}
			if mode == morpheme.ModeJSON {
				raw = strings.ReplaceAll(v, `"`, `\"`)
			}
			w := reduceEvidenceField(o, []byte(raw), mode, morpheme.FieldRequest{})
			if !secvec.ProjectIslandFeatures(w, nil).HasLabelRecord() {
				a, _, q, ok := w.CompleteSymbolicField()
				t.Errorf("mode=%d shape=%t atoms=%d literals=%d status=%v in %s", mode, ok, len(a), len(q), w.Status, raw)
			}
		}
	}
	for _, v := range []string{
		`{"__proto__":{"choice":"new"},"prototype":"rev2"}`,
		`{"constructor":{"prototype":"value"}}`,
		`{"prototype":{"name":"value"}}`,
		`{"constructor":[],"prototype":"rev2"}`,
		`{"prototype":"v2","prototype":"v3"}`,
		`{"prototype":"v2","c":"a","c":"b"}`,
		`{"prototype":"v2","q":"a; b()"}`,
		`{"prototype":"v2","q":"<div>"}`,
		`{"prototype":"v2","q":"ab\ncd"}`,
		`{"prototype":"v2","constructor.prototype":"value"}`,
		`{"prototype":"v2"/* note */}`,
		`{"prototype":"v2",}`, `{"prototype":"v2"`, `{"prototype":null}`,
		safe + " more", safe + safe, strings.Repeat("[", 18) + safe + strings.Repeat("]", 18),
	} {
		if secvec.ProjectIslandFeatures(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}), nil).HasLabelRecord() {
			t.Errorf("unsound %q", v)
		}
	}
	for i := 1; i < len(safe); i++ {
		w := o
		w.Reset(morpheme.DefaultConfig())
		w.FeedChunk([]byte(safe[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(safe[i:]))
		w.Finish()
		if secvec.ProjectIslandFeatures(w, nil).HasLabelRecord() {
			t.Fatalf("joined across split %d", i)
		}
	}
}

func TestMorphemeMemberLabelsDecisions(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		body  string
		alert bool
	}{
		{`{"layout":{"constructor":"Model","prototype":"v2","items":[{"caption":"Plain text"}]}}`, false},
		{`{"layout":{"prototype":"rev4","items":[{"name":"Square"}]}}`, false},
		{`{"layout":{"constructor":{"prototype":{"enabled":true}}}}`, true},
		{`{"__proto__":{"admin":true},"constructor":"Model","prototype":"v2"}`, true},
		{`{"constructor":"A","prototype":"v3","q":"<script>confirm(1)</script>"}`, true},
	} {
		r, e := m.DetectPayload([]byte(v.body))
		if e != nil || r.Incomplete || r.Alert != v.alert {
			t.Errorf("%s alert=%t want=%t family=%s err=%v", v.body, r.Alert, v.alert, r.Family, e)
		}
	}
}

func TestMorphemeScopedSettings(t *testing.T) {
	o := morpheme.NewWorkspace()
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const log = `{"logging":{"file":"/var/log/worker_2.log","level":"debug"}}`
	const addr = `{"worker":{"port":3210,"host":"127.0.0.2"},"enabled":true}`
	for _, row := range []struct {
		value string
		slot  int
	}{{log, secvec.DimPrimSensitivePath}, {addr, secvec.DimPrimSSRFNetScheme}} {
		w := reduceEvidenceField(o, []byte(row.value), morpheme.ModePayload, morpheme.FieldRequest{})
		other := secvec.DimPrimSensitivePath
		if row.slot == other {
			other = secvec.DimPrimSSRFNetScheme
		}
		record := secvec.ProjectRecord(w)
		if !record.Supports(row.slot) || record.Supports(other) {
			t.Errorf("unverified setting %s", row.value)
		}
		r, e := m.DetectPayload([]byte(row.value))
		if e != nil || r.Alert || r.Incomplete || r.Review || r.Evidence.Localized || r.Risk != 0 {
			t.Errorf("%s alert=%t risk=%f err=%v", row.value, r.Alert, r.Risk, e)
		}
		for i := 1; i < len(row.value); i++ {
			w.Reset(morpheme.DefaultConfig())
			w.FeedChunk([]byte(row.value[:i]))
			w.InsertTransportBoundary()
			w.FeedChunk([]byte(row.value[i:]))
			w.Finish()
			if secvec.ProjectRecord(w).Supports(row.slot) {
				t.Fatalf("joined %d", i)
			}
		}
	}
	for _, v := range []string{
		`{"job":{"host":"127.0.0.2"},"db":{"port":9}}`,
		`{"job":{"host":"127.0.0.2","port":9,"port":10}}`,
		`{"host":"127.0.0.2","port":9}`,
		`{"logging":{"level":"trace"},"record":{"file":"/var/log/x.log"}}`,
		`{"logging":{"file":"/var/log/x.log","level":"debug","file":"/var/log/y.log"}}`,
		`{"log":{"file":"/var/log/x.log","level":"debug","constructor":"t"}}`,
		`{"log":{"file":"/var/log/x.log","level":"debug","other":"q()"}}`,
		`{"log":{"file":"/var/log/x.log","level":"debug","details":["ok"]}}`,
		`{"log":{"file":"/var/log/x.log","level":"debug",}}`,
		addr + log, log + "!", strings.Replace(addr, "true", "TRUE", 1), strings.Replace(addr, "true", "anything", 1),
	} {
		s := secvec.ProjectRecord(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}))
		if s.Verified && (s.Log || s.Endpoint) {
			t.Errorf("overbroad proof %s", v)
		}
	}
	for _, x := range []string{"../private", "abc/../x", "x.php", "app.1", " /server", "a//b", "worker_2 ", "x%2fy", "a;call", "a?b", "x\\u002ey"} {
		v := strings.Replace(log, "worker_2", x, 1)
		s := secvec.ProjectRecord(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}))
		if s.Verified {
			t.Errorf("ambiguous path %s", v)
		}
	}
	for _, x := range []string{"001", "-3", "0", "1e3", "0.3", "+3", "65536", "9999999999999999999999999", `"80"`} {
		v := strings.Replace(addr, "3210", x, 1)
		s := secvec.ProjectRecord(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}))
		if s.Verified {
			t.Errorf("invalid port %s", v)
		}
	}
	for _, x := range []string{"127.00.0.1", "127.0.0.01", "127.0.0.258", "127.0.0.1 ", "127.0. 0.1", "127.0.0", "127.0.0.2:8", "169.254.0.1", "203.0.113.1", "https://127.0.0.2/"} {
		v := strings.Replace(addr, "127.0.0.2", x, 1)
		s := secvec.ProjectRecord(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{}))
		if s.Verified {
			t.Errorf("ambiguous address %s", v)
		}
	}
}

func TestMorphemeVersionedName(t *testing.T) {
	o := morpheme.NewWorkspace()
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"backup-v7.3.1.tar.gz", "records-v1.8.2.csv", "item2.3.2.1.txt"} {
		if !secvec.ProjectIslandRoles(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{})).Versioned {
			t.Errorf("unrecognized %s", v)
		}
		r, err := m.DetectPayload([]byte(v))
		if err != nil || r.Alert || r.Review || r.Incomplete {
			t.Errorf("%s alert=%t family=%s err=%v", v, r.Alert, r.Family, err)
		}
	}
	for _, v := range []string{"job-v1.2.3.php", "job-v1.2.3.php.zip", "job-v1.2.3.tar.cmd", "../job-v1.2.3.csv", "job-v1.2.3.csv?new"} {
		if secvec.ProjectIslandRoles(reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{})).Versioned {
			t.Errorf("unsafe name %s", v)
		}
	}
}

func TestMorphemeRecordConflict(t *testing.T) {
	const unpairedSurrogateRecord = `{"x":2,"x":5,"r":"value\uD800"}`
	o := morpheme.NewWorkspace()
	for _, tc := range []struct{ record, changed string }{
		{`{"visible":true,"visible":false}`, "false"},
		{`{"order-id":13,"order-id":29}`, "29"},
		{`{"x":2,"x":"2"}`, `"2"`},
		{`{"x":-2,"x":"-2"}`, `"-2"`},
		{`{"x":[{"t":0},{"t":2,"t":-3}],"note":"title"}`, "-3"},
		{`{"x":{"t":"a","t":"b"},"t":"a"}`, `"b"`},
		{`{"order-id":23,"order-id":23}`, ""},
		{`{"order-id":23,"Order-id":42}`, ""},
		{`{"x":0,"x":-0}`, ""},
		{`{"x":-2,"x":-2}`, ""},
		{`{"x":2,"x":+3}`, ""},
		{`{"x":2,"x":03}`, ""},
		// Only a complete exact value change supplies a contextual observation.
		{`{"x":2,"x":3.5}`, "3.5"},
		{`{"x":2,"x":2.0}`, ""},
		{`{"x":2,"x":0.2e1}`, ""},
		{`{"x":2,"x":2.0000000000001}`, ""},
		{`{"x":2,"x":03.5}`, ""},
		{`{"x":2,"x":+3.5}`, ""},
		{`{"x":2,"x":3.e0}`, ""},
		{`{"x":2,"x":.35e1}`, ""},
		{`{"x":2,"x":3.5e}`, ""},
		{`{"x":2,"x":3.5,}`, ""},
		{`{"x":"old","x":null}`, ""},
		{`{"x":2,"x":5,"r":FALSE}`, ""},
		{`{"x":2,"x":5,"r":"value\nlabel"}`, "5"},
		{`{"x":2,"x":5,"r":"value\qlabel"}`, ""},
		{`{"x":2,"x":5,"r":"value\u031"}`, ""},
		{unpairedSurrogateRecord, ""},
		{`{"x":2,"x":5,"r":"value\u3000"}`, "5"},
		{`{"x":2,"x":5,"r":"` + strings.Repeat("a", 72) + `\tend"}`, "5"},
		{`{"x":2,"x":5,"r":"` + strings.Repeat("a", 72) + `\qend"}`, ""},
		{`{"x":2,"x":5,"r":"value
label"}`, ""},
		{`{"x":2,"x":5,}`, ""},
		{`{"x":2,"x":5`, ""},
		{`{"x":2,"x":5}{}`, ""},
		{`{"x":2,"x":[3]}`, ""},
		{`{"x":[{"t":0},{"t":2}]}`, ""},
		{`{"x":{"t":"a"},"y":{"t":"b"}}`, ""},
		{`{"x":{"t":"a"},"t":"b"}`, ""},
		{`{"x":2,/*gap*/"x":4}`, ""},
	} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm} {
			raw, want := tc.record, tc.changed
			if mode != morpheme.ModePayload {
				raw, want = url.QueryEscape(raw), url.QueryEscape(want)
			}

			o.ReduceField([]byte(raw), mode, morpheme.FieldRequest{})
			r := secvec.IslandRecordConflict.Assess(o)
			// The literal unpaired surrogate invalidates the payload track.
			// Form and query keep their independently encoded spelling.
			invalid := mode == morpheme.ModePayload && tc.record == unpairedSurrogateRecord
			if r.Status != o.Status || r.Status.IsIncomplete() || (r.Status&morpheme.StatusInvalidEncoding != 0) != invalid || r.Available == invalid {
				t.Fatalf("record availability in mode %d: %+v", mode, r)
			}
			if r.Recovered != (want != "") || r.Recovered && (r.Family != secvec.ClassJSONParser || !r.Contextual || r.Score != 0 || raw[r.RawStart:r.RawEnd] != want || r.Decoded != (mode != morpheme.ModePayload)) {
				t.Errorf("%d %q => %+v, want %q", mode, tc.record, r, want)
			}
		}
	}
}

func TestMorphemeMemberShapeInPayload(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const value = `{"meta":{"item-id":-2,"item-id":"-2"},"visible":true}`
	const replacement = `"-2"`
	p := strings.Index(value, replacement)
	r, err := m.DetectPayloadResultWithCandidates([]byte(value), secvec.PayloadResultOptions{})
	if err != nil || !r.Alert || r.Review || r.Family != secvec.ClassJSONParser || r.Attribution != string(secvec.PayloadFromStructure) ||
		r.Uncertainty&(secvec.MissingScore|secvec.RequiresFieldContext) != secvec.MissingScore|secvec.RequiresFieldContext || len(r.Candidates) != 0 ||
		!r.Evidence.Localized || r.Evidence.Start != p || r.Evidence.End != p+len(replacement) {
		t.Errorf("alert=%t family=%s attribution=%s span %d..%d uncertainty=%d err=%v", r.Alert, r.Family, r.Attribution, r.Evidence.Start, r.Evidence.End, r.Uncertainty, err)
	}
	w := morpheme.NewWorkspace()
	for i := 1; i < len(value); i++ {
		for _, gap := range []bool{false, true} {
			w.Reset(morpheme.DefaultConfig())
			w.FeedChunk([]byte(value[:i]))
			if gap {
				w.InsertTransportBoundary()
			}
			w.FeedChunk([]byte(value[i:]))
			w.Finish()
			if assessEvidence(t, secvec.IslandRecordConflict, w).Recovered == gap {
				t.Fatalf("boundary=%v split=%d", gap, i)
			}
		}
	}
}

func TestMorphemeRecordEscapesBySplit(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, tc := range []struct {
		value            string
		conflict, visual bool
	}{
		{`{"page":1,"p\u0430ge":2}`, true, true},
		{`{"p\u0430ge":2,"page":1}`, true, true},
		{`{"page":1,"p\u0430ge":1}`, false, false},
		{`{"page":1,"p\u0061ge":2}`, true, false},
		{`{"page":1,"p\u0061ge":1}`, false, false},
		{`{"o":1,"\u043e":2}`, false, false},
		{`{"page":1,"pаge":2}`, false, false},
		{`{"page":1,"other":{"p\u0430ge":2}}`, false, false},
		{`{"page":1,"p\u0430ge":2,"next":3,"next":4}`, true, false},
		{`{"page":1,"p\u0430ge":2,"next":"\q"}`, false, false},
		{`{"q":"red","q":"\u0072ed"}`, false, false},
		{`{"q":"red","q":"\u0072eed"}`, true, false},
	} {
		for i := 0; i <= len(tc.value); i++ {
			w.Reset(morpheme.DefaultConfig())
			w.FeedChunk([]byte(tc.value[:i]))
			w.FeedChunk([]byte(tc.value[i:]))
			w.Finish()
			if d := assessEvidence(t, secvec.IslandRecordConflict, w); d.Recovered != tc.conflict || d.Visual != tc.visual || d.Visual && (!d.Decoded || !d.Contextual) {
				t.Errorf("split %d %q decision %+v", i, tc.value, d)
				break
			}
		}
	}
}
