//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func declarationSamples() []string {
	const head = "<!DOCTYPE report><report>public notes"
	const body = "ordinary field; "
	const tail = "</report>"
	var cases []string
	for _, width := range []int{4095, 4096, 4097, 6100} {
		k := width - len(head) - len(tail)
		cases = append(cases, head+strings.Repeat(body, k/len(body))+body[:k%len(body)]+tail)
	}
	cases = append(cases, "<!--"+strings.Repeat("x", 4100)+"-->\n"+head+tail, strings.Repeat("a", 4092)+head+tail, head+strings.Repeat("w", 4094-len(head))+"<!-- comment -->"+tail)
	// Repeat a two-byte unit to test the same boundaries with no run reduction.
	cases = append(cases, "<!--"+strings.Repeat("xy", 2050)+"-->\n"+head+tail, strings.Repeat("ab", 2046)+head+tail, head+strings.Repeat("wz", (4095-len(head))/2)+"<!-- comment -->"+tail)
	return cases
}

// The declaration budget counts source bytes before eliding comments.
// Field and request hashes cover every float32 coordinate from 94ab1ff / 1436989.
// The public API before the cutover also measures source length and entropy
// before run reduction (coordinates 8, 9). Check this contract independently.
func TestFieldSourcePrefix(t *testing.T) {
	expected := [][2]string{
		{"f40d1f94e0b70e7d18a1fa103941cdec3994f8c3d974a7145940826114f6e310", "6a7bff2038ce1f7ca1940da6a944a0c997b637f40441ff71ca3c8d337a0f3ca4"},
		{"870bfc52e42b23e1e7d69bc49edfe148c66aef42d74c1db76e85f52806135361", "1fac9a04059ad3f6953a222c6bbebec54bb2ecfc98fe9cbf5078b3c7f909ae93"},
		{"c065cca4b2ef0e749b48b6d48d4d82bd6b6a03c50a000626400b555dbe911392", "1fac9a04059ad3f6953a222c6bbebec54bb2ecfc98fe9cbf5078b3c7f909ae93"},
		{"37ebceab0572238f8ef82e4de42851fad953a2646cd6db7a42cf128cd3026329", "1fac9a04059ad3f6953a222c6bbebec54bb2ecfc98fe9cbf5078b3c7f909ae93"},
		{"964376f8747deead081e6f215cee079b805603baf095a30d8ed3f5e67389a617", "02300c8832e57e523e3861ed1d011753ff410ee4a6f52645a8512efc4398932e"},
		{"2de4a625ccae2607df2e5584f9d56ebb6fa4bb1e9441cffd21dbf2f06a23d059", "c8a081a62fbccc0ad711fc26fa1233165c8f859543bdcccc4624483d2ccb7f92"},
		{"db1a6b22e37b425871adee3148398b868c5009b4807bc99f01df33133105a105", "e1e253718116929c4358598236fce6fb8d81ec7f3d88338971e401de531cede9"},
		{"77a5ba549dae9d3245ed3752f35af11bb9346c7945eed13cdad2d17826fe8a7d", "bdfe676081e1927a2a554e8f393baa8536cf076d70d8dc8aefe9a8ce15b59b7f"},
		{"5cb4214ae4e27f540075b326deae4dc2841e0794de1f13f075102ca3a3257c9f", "7fa16035891e10a900430ab1a4662dbf4b078c801991f0392cc394e26a9bd713"},
		{"e2891a01f140d2ee033126a403631de9c966646e2c05776c42eeb8ef9b980430", "ee0cff0d2c79b1cb0992e0e07eff3914cffaa07c010ea4dbed467d4b5276c228"},
	}
	public := [...]string{
		"f40d1f94e0b70e7d18a1fa103941cdec3994f8c3d974a7145940826114f6e310",
		"870bfc52e42b23e1e7d69bc49edfe148c66aef42d74c1db76e85f52806135361",
		"c065cca4b2ef0e749b48b6d48d4d82bd6b6a03c50a000626400b555dbe911392",
		"37ebceab0572238f8ef82e4de42851fad953a2646cd6db7a42cf128cd3026329",
		"3afb44469a8c3ac01d05c346adc703315b0bcc9e395f55bb381339d318a122b0",
		"bdda21bf514c635200cd712d321513712deeff397b825ea76c16c9f8968bd622",
		"c48c49f672b943f0ddbb396ba10d2280642464067dc7f7215e4c64995501b904",
		"77a5ba549dae9d3245ed3752f35af11bb9346c7945eed13cdad2d17826fe8a7d",
		"5cb4214ae4e27f540075b326deae4dc2841e0794de1f13f075102ca3a3257c9f",
		"e2891a01f140d2ee033126a403631de9c966646e2c05776c42eeb8ef9b980430",
	}
	var r byteVectorReader
	var session sv.FieldSession
	for i, src := range declarationSamples() {
		raw := []byte(src)
		if got := spellingDigest(sv.EmbedPayload4x(raw)); got != public[i] {
			t.Errorf("doc %d public projection differs", i)
		}
		req := []byte("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n" + src)
		if got := columnVectorHash(sv.EmbedHTTP2x(req, nil, sv.FlowMeta{})); got != expected[i][1] {
			t.Errorf("doc %d request projection differs", i)
		}
		if e := session.Reset(plans.FlowPayload, 0, func(sv.FieldResult) {}); e != nil {
			t.Fatal(e)
		}
		commits := 0
		if e := session.ObserveActions(func(f sv.FieldActionFacts) {
			commits++
			facts, present := vecplan.Containers(f.Actions, ragel.TrackRaw)
			markup, known := facts.Markup(f.Actions, ragel.TrackRaw)
			if !present || !known || markup.NeedsEntity || markup.Remote {
				t.Errorf("doc %d complete local prefix not proven, present=%t known=%t pending=%t", i, present, known, markup.NeedsEntity)
			}
		}); e != nil {
			t.Fatal(e)
		}
		if n, e := session.Feed(raw, true); e != nil || n != len(raw) || commits != 1 {
			t.Fatalf("doc %d commits %d bytes %d, err %v", i, commits, n, e)
		}
		for _, cut := range []int{0, 1, 4093, 4095, 4096, 4097, len(src)} {
			if cut > len(src) {
				continue
			}
			if !r.read(raw, cut) {
				t.Errorf("doc %d cut %d submission", i, cut)
				continue
			}
			v, ok := r.result.Vector4x()
			if !ok || spellingDigest(v) != expected[i][0] {
				t.Errorf("doc %d cut %d field projection ready=%t", i, cut, ok)
			}
		}
	}
}
