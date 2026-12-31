package secvec

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"net/url"
	"strings"
	"testing"
)

func TestArgumentIntervalObservations(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const attr = "style=width:expression(confirm("
	var rows []string
	for i := 1; i <= 64; i++ {
		rows = append(rows, strings.Replace(entryOne, ":1,", fmt.Sprintf(":%d,", i), 1))
	}
	for i, v := range []string{"29 OR 733=9", "sh -c pwd", "sh%20-c%20pwd", "{{2*9}}", "｛｛１７＊６｝｝", "#{settings.get('PRIVATE_KEY')}", "item=green\nX-Sample-Label: tea", "item=green%0D%0AX-Sample-Label: tea", attr + "2))", url.QueryEscape(attr) + "2))", strings.Repeat("Ordinary paragraph with a short sentence.\n\n", 512) + attr + "2))", "JyBCRSA0Mj00Mi0t", "JyBCRSA0Mj00Mg==", "42' OR 6+5=11-- cmd /c hostname", "2+2=4", "image_001.png", entryOne, refList, "[" + strings.Join(rows, ",") + "]", "{{range $comment := $.Items}}", "{{ [1, 2, 3, 4]|reject(\"even\")|join(\",\") }}", "    def __repr__(self):\n        return \"<{}: {}>\".format(self.__class__.__name__, self.label)", "( |(cn=East)(cn=West))", "(|(cn=East)(cn=West))", "See the [API reference](https://docs.example.test/help/swagger-ui) for a complete list of data types.", "The catalog includes an `id` field with a `label` field for each item.", "The `--base-url` option appears in our catalog with the example `http://localhost:8080/docs/`.", "sku,amount\nA,3.60\nB,1.00", "Hibernate: select w.code as code2 from widgets w where w.kind=?;", `{"query": "SELECT sku FROM items WHERE label='Ocean.blue';"}`, `<!DOCTYPE html><html><head><title>Library</title></head><body><h2>Open hours</h2></body></html>`, `<form method='get' action='/catalog/find'><input type='search' name='query'><button>Find</button></form>`} {
		contractIntervals(t, []byte(v), func(s *contractInterval) {
			ev, z := s.event, s.z
			if ev.Index+1 < z.count && i == 10 {
				return
			}
			a, st, f, reg, id, x, p := ev.Parent.Results(), &z.stats, z.plan.flags, z.plan.regs, z.plan.ids, &z.seed.sum, s.predict(t, m)
			t.Logf("case=%d[%d/%d] %d..%d fam=%s:%v:%v veto=%v hard=%v ser=%v src=%.2f doc=%.2f pack=%.2f b64=%d dom=%d %d..%d enc=%t raw=%x dec=%x norm=%d fences=%v", i, ev.Index, z.count, ev.Span.Start, ev.Span.End, p.Label, p.Tier, p.IsAttack, p.AllowlistVetoed, x.hardExploit, x.benignSerialized, s.vector[Dim2xSuppressSourceCode], x.docArticleSignal, x.packerSignal, st.B64Len, x.dominantChainID, x.needleRelFrom, x.needleRelTo, x.needleFromDecoded, a.ChainWords(ragel.TrackRaw)[0], a.ChainWords(ragel.TrackDecoded)[0], st.NormLen, st.HasFences)
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if !a.Available(tr) {
					continue
				}
				var list string
				for k, flag := range []ragel.FlagID{f.numericPredicate, f.encodedPredicate, f.headerTransition, f.templateProduct, f.templateRuntime, f.templateFolded, f.indexedRef, f.indexedList, f.commandAction, f.numericDisplay, f.numericOrdinals, f.hardSQLStandalone, f.hardSQLConfirm, f.hardSSTIStandalone, f.crlfSynthHeader, f.htmlDocMarkup} {
					if a.Flag(tr, flag) {
						list += []string{"num", "enc", "hdr", "prod", "runtime", "fold", "obj", "list", "cmd", "numdis", "ord", "sql", "sqlc", "ssti", "crlf", "html"}[k] + " "
					}
				}
				a0, a1, cmd := a.Register(tr, reg.attributeStart), a.Register(tr, reg.attributeEnd), a.Register(tr, reg.scalarLaunch)
				pos, _ := a.ChainPositions(tr)
				if list != "" || a1 != 0 || cmd != 0 || pos.Count > 0 {
					t.Logf(" tr=%d flags=%s attr=%d:%d cmd=%d ord=%d pos=%d:%d:%d/%t deser=%d", tr, list, a0, a1, cmd, a.Slot(tr, z.plan.slots.linkedOrdinal), pos.Count, pos.FirstFrom, pos.FirstTo, pos.Incomplete, a.Chain(tr, id.deserJavaJSON).Unfenced)
				}
			}
		})
	}
}
