//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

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
