package secvec_tests

import (
	"github.com/yaklang/secvec/vecplan"
	"strings"
	"testing"
)

// The original interaction model groups adjacent even/odd codes. Its
// folded groups do not change the spelling of the three syntax markers.
func TestBusinessNameFacts(t *testing.T) {
	groups := [...]string{
		"login email user username account", "password passwd pwd otp",
		"client_id clientid", "grant_type response_type",
		"search q keyword term", "page limit page_size offset filter sort",
		"role speaker", "content message text", "event event_type action",
		"time timestamp ts created_at", "metric measurement series",
		"value reading", "sku product product_id item_id", "qty quantity units",
		"query", "operationname operation_name",
	}
	name := func(s string) vecplan.BusinessName {
		f := vecplan.NameSpelling().ReadString(s)
		return vecplan.ProjectBusinessName(len(s), f.Classes, f.Forms)
	}
	for code, group := range groups {
		for _, word := range strings.Fields(group) {
			for _, s := range []string{word, strings.ToUpper(word)} {
				got := name(s)
				if got.Index() != code || got.Text() != (s == "text") || got.Operator() || got.Variables() {
					t.Errorf("name %q got %d/%x want %d", s, got.Index(), got, code)
				}
			}
			for _, s := range []string{"a." + word, word + ".", "$" + word, "_" + word, "é" + word, word + "\x00"} {
				if got := name(s); got.Index() != -1 || got.Operator() != (s[0] == '$') {
					t.Errorf("neighbor %q got %x", s, got)
				}
			}
		}
	}
	for _, s := range []string{"", "$", "$名", "$a", "variables", "Variables", "a.variables", "variables."} {
		got := name(s)
		if got.Index() != -1 || got.Operator() != (len(s) > 1 && s[0] == '$') || got.Variables() != (s == "variables") || got.Text() {
			t.Errorf("marker %q got %x", s, got)
		}
	}
}
