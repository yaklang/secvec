package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeScalarMemberProof(t *testing.T) {
	var o islandObserver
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
			w := o.read([]byte(raw), mode)
			if !memberLabels(w) {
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
		if memberLabels(o.read([]byte(v), morpheme.ModePayload)) {
			t.Errorf("unsound %q", v)
		}
	}
	for i := 1; i < len(safe); i++ {
		w := o.ws
		w.Reset(morpheme.DefaultConfig())
		w.FeedChunk([]byte(safe[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(safe[i:]))
		w.Finish()
		if memberLabels(w) {
			t.Fatalf("joined across split %d", i)
		}
	}
}

func TestMorphemeMemberLabelsDecisions(t *testing.T) {
	m, err := DefaultPayloadModel()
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
	var o islandObserver
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const log = `{"logging":{"file":"/var/log/worker_2.log","level":"debug"}}`
	const addr = `{"worker":{"port":3210,"host":"127.0.0.2"},"enabled":true}`
	for _, row := range []struct {
		value string
		slot  int
	}{{log, DimPrimSensitivePath}, {addr, DimPrimSSRFNetScheme}} {
		w := o.read([]byte(row.value), morpheme.ModePayload)
		other := DimPrimSensitivePath
		if row.slot == other {
			other = DimPrimSSRFNetScheme
		}
		if !settingsVote(w, row.slot) || settingsVote(w, other) {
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
			if settingsVote(w, row.slot) {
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
		var s recordSettings
		if verifyRecord(o.read([]byte(v), morpheme.ModePayload), &s) && (s.log || s.endpoint) {
			t.Errorf("overbroad proof %s", v)
		}
	}
	for _, x := range []string{"../private", "abc/../x", "x.php", "app.1", " /server", "a//b", "worker_2 ", "x%2fy", "a;call", "a?b", "x\\u002ey"} {
		v := strings.Replace(log, "worker_2", x, 1)
		var s recordSettings
		if verifyRecord(o.read([]byte(v), morpheme.ModePayload), &s) {
			t.Errorf("ambiguous path %s", v)
		}
	}
	for _, x := range []string{"001", "-3", "0", "1e3", "0.3", "+3", "65536", "9999999999999999999999999", `"80"`} {
		v := strings.Replace(addr, "3210", x, 1)
		var s recordSettings
		if verifyRecord(o.read([]byte(v), morpheme.ModePayload), &s) {
			t.Errorf("invalid port %s", v)
		}
	}
	for _, x := range []string{"127.00.0.1", "127.0.0.01", "127.0.0.258", "127.0.0.1 ", "127.0. 0.1", "127.0.0", "127.0.0.2:8", "169.254.0.1", "203.0.113.1", "https://127.0.0.2/"} {
		v := strings.Replace(addr, "127.0.0.2", x, 1)
		var s recordSettings
		if verifyRecord(o.read([]byte(v), morpheme.ModePayload), &s) {
			t.Errorf("ambiguous address %s", v)
		}
	}
}

func TestMorphemeVersionedName(t *testing.T) {
	var o islandObserver
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"backup-v7.3.1.tar.gz", "records-v1.8.2.csv", "item2.3.2.1.txt"} {
		if scalarNotation(o.read([]byte(v), morpheme.ModePayload)) != notationVersioned {
			t.Errorf("unrecognized %s", v)
		}
		r, err := m.DetectPayload([]byte(v))
		if err != nil || r.Alert || r.Review || r.Incomplete {
			t.Errorf("%s alert=%t family=%s err=%v", v, r.Alert, r.Family, err)
		}
	}
	for _, v := range []string{"job-v1.2.3.php", "job-v1.2.3.php.zip", "job-v1.2.3.tar.cmd", "../job-v1.2.3.csv", "job-v1.2.3.csv?new"} {
		if scalarNotation(o.read([]byte(v), morpheme.ModePayload)) == notationVersioned {
			t.Errorf("unsafe name %s", v)
		}
	}
}
