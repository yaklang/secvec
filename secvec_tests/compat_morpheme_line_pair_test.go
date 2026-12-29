package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeLinePairOwnership(t *testing.T) {
	o := morpheme.NewWorkspace()
	const field = "Link: <https://static.example.test/guide>; rel=help"
	v := "manual%0D%0A" + field + "%0d%0a"
	for _, item := range []struct {
		mode  morpheme.InputMode
		value string
		ok    bool
	}{
		{morpheme.ModePayload, v, true},
		{morpheme.ModeForm, url.QueryEscape(v), true},
		{morpheme.ModeQuery, url.QueryEscape(v), true},
		{morpheme.ModeJSON, "manual\\r\\nData-\\u200bAuthor: edit", true},
		{morpheme.ModeJSON, "manual\\r\\n\\u0000Data-Author: edit", true},
		{morpheme.ModeJSON, "manual\\r\\nData-Author: edit", false},
		{morpheme.ModeJSON, "manual\\r\\nData-Author: \\u0000edit", false},
		{morpheme.ModeJSON, "manual\\bData-Author: edit", false},
		{morpheme.ModePayload, "manual\r\n" + field + "\r\n", false},
		{morpheme.ModePayload, "manual%20" + field + "%0d%0a", false},
		{morpheme.ModePayload, "example " + v, false},
		{morpheme.ModePayload, v + "note", false},
		{morpheme.ModePayload, "manual%0d%0aLink: <https://static.example.test/>; rel=%0d%0a", false},
		{morpheme.ModePayload, "manual%0d%0aLink: <https://static.example.test/>; title=help%0d%0a", false},
		{morpheme.ModePayload, "manual%0d%0aCaption: <https://static.example.test/>; rel=help%0d%0a", false},
		{morpheme.ModePayload, "manual%0d%0aLink: <https://static. example.test/>; rel=help%0d%0a", false},
		{morpheme.ModePayload, "manual%0d%0aLink: <https://static.example.test/>; rel=\"help%0d%0a", false},
		{morpheme.ModeForm, url.QueryEscape(url.QueryEscape(v)), false},
	} {
		w := reduceEvidenceField(o, []byte(item.value), item.mode, morpheme.FieldRequest{Pair: true})
		d := assessEvidence(t, secvec.IslandLinePair, w)
		if d.Recovered != item.ok || item.ok && (!d.Contextual || !d.Decoded || !d.Structural || d.Family != secvec.ClassCRLF || d.RawStart != 6 || int(d.RawEnd) != len(item.value)) {
			t.Errorf("mode %d %q: got %+v", item.mode, item.value, d)
		}
	}
}
