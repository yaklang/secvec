//go:build secvec_accuracy_wip

package secvec

import (
	"slices"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

// The enclosing property and the nested list can advance in the same
// message. Their ordered-key cursors must not take over each other's role.
func TestHTTPSubscribedInterleavedProperties(t *testing.T) {
	var k parameterKeys
	const input = "GET / HTTP/1.1\r\nX-First: teal\r\nCookie: color=light.green\r\nX-Other: sand\r\nCookie: tone=dark.brown\r\nAuthorization: Basic demo\r\nX-Tail: pearl\r\n\r\n"
	for i := 0; i < 3; i++ {
		k.begin()
		d := dissectHTTPColumns([]byte(input), nil, FlowMeta{}, nil, &k)
		k.complete(d.Params)
		if len(d.Params) != 6 || k.failed != 0 || k.separate != 0 || k.shared != 4 || k.framed != 2 {
			t.Fatalf("slots=%d failed=%d separate=%d shared=%d nested=%d", len(d.Params), k.failed, k.separate, k.shared, k.framed)
		}
		for j, v := range d.Params {
			var keys vecplan.LexicalKeys
			keys.Collect([]byte(v.Value))
			if !slices.Equal(k.columns.rows[j], keys.Index[:keys.Count]) {
				t.Fatal("lexical keys of a different field", i, j)
			}
		}
	}
}
