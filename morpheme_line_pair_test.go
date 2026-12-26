package secvec

import (
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
)

func TestMorphemeLinePairOwnership(t *testing.T) {
	var o islandObserver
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
		w := o.readView([]byte(item.value), item.mode, morpheme.FieldRequest{Pair: true})
		d := splitReference(w)
		if d.recover != item.ok || item.ok && (!d.contextual || !d.decoded || !d.structural || d.family != ClassCRLF || d.start != 6 || int(d.end) != len(item.value)) {
			t.Errorf("mode %d %q: got %+v", item.mode, item.value, d)
		}
	}
}
