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
