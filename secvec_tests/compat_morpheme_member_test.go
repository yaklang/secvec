package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestMorphemeMemberWriteAuthority(t *testing.T) {
	observer := morpheme.NewWorkspace()
	for _, s := range []string{
		"title.color=green", "view[label][title]=ok", "constructor[title]=yes", "prototype[caption]=ok",
		"view.constructor.title=object", "view.constructor.path.prototype.label=shown", "view.Constructor.prototype.color=blue",
		"constructor.prototype", "constructor.prototype=entry", "__proto__", "label=__proto__",
		"constructor[prototype][title]", "view[__proto__]=title", "view[__proto__][label]=ok&extra[",
		"guide: constructor.prototype.title=text", "view[constructor]&other[prototype][label]=x",
		"constructor/* note */.prototype.title=text", "constructor.prototype.title=one two",
		"view[__constructor__][prototype][title]=red", "object.prototype.label=one", "config.prototype.enabled=1",
		`{"constructor":{"label":true},"view":{"prototype":{"color":true}}}`,
		`{"__proto__":"title"}`, `{"view":"__proto__"}`, `{"prototype":{"title":1}}`,
	} {
		x := reduceEvidenceField(observer, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := assessEvidence(t, secvec.IslandMemberWrite, x); d.Recovered {
			t.Errorf("unowned path %q accepted", s)
		}
	}
	for _, s := range []string{
		"constructor[prototype][title]=blue", "view.constructor.prototype.label=green", "view[__proto__][caption]=green",
		"Object['prototype'].label=2", "view['__proto__'].caption=1", "constructor.ｐｒｏｔｏｔｙｐｅ.title=2",
		`{"constructor":{"prototype":{"title":true}}}`, `{"__proto__":{"caption":3}}`,
	} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm} {
			raw := s
			if mode != morpheme.ModePayload {
				raw = url.QueryEscape(s)
			}
			d := assessEvidence(t, secvec.IslandMemberWrite, reduceEvidenceField(observer, []byte(raw), mode, morpheme.FieldRequest{}))
			if !d.Recovered || !d.Contextual || !d.Structural || d.Family != secvec.ClassProtoPollution || d.RawStart != 0 || int(d.RawEnd) != len(raw) {
				t.Errorf("mode %d %q %+v", mode, s, d)
			}
		}
	}
}

func TestMorphemeMemberPayloadResult(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const v = "ｃｏｎｓｔｒｕｃｔｏｒ．ｐｒｏｔｏｔｙｐｅ．ｔｉｔｌｅ＝３"
	r, err := pm.DetectPayloadResult([]byte(v), secvec.PayloadResultOptions{})
	if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || r.Family != secvec.ClassProtoPollution || r.Uncertainty&secvec.RequiresFieldContext == 0 ||
		!r.Evidence.Localized || !r.Evidence.Decoded || r.Evidence.Start != 0 || r.Evidence.End != len(v) {
		t.Fatalf("lost contextual assignment: %+v %v", r, err)
	}
}

func TestMemberWriteAdmissionScope(t *testing.T) {
	var st ragel.StreamStats
	st.RawByteMask[0] = 1<<'.' | 1<<'='
	st.BytesTotal = 35
	admits := func() bool { var g secvec.IslandDemand; g.Observe(&st); return g.Subscriptions().MemberWrite }
	if !admits() {
		t.Fatal("lost compact assignment")
	}
	st.RawByteMask[0] |= 1<<'\n' | 1<<':' | 1<<'"'
	st.Spaces = 1
	if admits() {
		t.Fatal("admitted multiline source")
	}
	st.RawTrim.FirstByte, st.RawTrim.LastByte = '{', '}'
	if admits() {
		t.Fatal("admitted a field containing assignments as a scalar object")
	}
	st.RawByteMask[0] &^= 1 << '='
	if !admits() {
		t.Fatal("lost a single object containing layout")
	}
	st.RawByteMask[0] |= 1 << ','
	if admits() {
		t.Fatal("admitted multiple branches")
	}
	st.RawByteMask[0], st.Spaces = 1<<'.', 0
	st.NormByteMask[0], st.HasDecoded = 1<<'=', true
	if admits() {
		t.Fatal("borrowed delimiters from other view")
	}
	st.NormByteMask[0] |= 1 << '.'
	if !admits() {
		t.Fatal("lost intact transformed view")
	}
	st.HasFences = true
	if admits() {
		t.Fatal("admitted fenced document")
	}
}

// These synthetic attributes describe a palette. No actual receiver
// or implementation is needed for a field-level ownership check.
const palettePair = "class.classLoader.palette.color=%{tone}x&class.classLoader.palette.label=.blue"

func TestMorphemePropertyAuthority(t *testing.T) {
	o := morpheme.NewWorkspace()
	for _, prefix := range []string{"class.classLoader.", "class.module.classLoader.", "class.protectionDomain.classLoader."} {
		raw := strings.ReplaceAll(palettePair, "class.classLoader.", prefix)
		a := assessEvidence(t, secvec.IslandMemberWrite, reduceEvidenceField(o, []byte(raw), morpheme.ModePayload, morpheme.FieldRequest{Layout: true}))
		if !a.Recovered || a.TypedSource || a.Family != secvec.ClassDeserialization || !a.Contextual || !a.PercentLiteral || int(a.RawEnd) != len(raw) {
			t.Errorf("lost bounded assignment: %+v", a)
		}
	}
	prefix := strings.Split(palettePair, "&")[0]
	for _, v := range []string{prefix, prefix + "&" + prefix, strings.ReplaceAll(palettePair, "classLoader", "renderer"), strings.Replace(palettePair, "classLoader", "classloader", 1), "notes: " + palettePair, palettePair + "&x", strings.Replace(palettePair, "%{tone}", "%2f", 1)} {
		if d := assessEvidence(t, secvec.IslandMemberWrite, reduceEvidenceField(o, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{Layout: true})); d.Recovered {
			t.Errorf("unbound message %q", v)
		}
	}
}
