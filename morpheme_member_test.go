package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

func TestMorphemeMemberWriteAuthority(t *testing.T) {
	var observer islandObserver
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
		x := observer.read([]byte(s), morpheme.ModePayload)
		if d := memberWriteDecision(x); d.recover {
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
			d := memberWriteDecision(observer.read([]byte(raw), mode))
			if !d.recover || !d.contextual || !d.structural || d.family != ClassProtoPollution || d.start != 0 || int(d.end) != len(raw) {
				t.Errorf("mode %d %q %+v", mode, s, d)
			}
		}
	}
}
func TestMorphemeMemberPayloadResult(t *testing.T) {
	pm, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const v = "ｃｏｎｓｔｒｕｃｔｏｒ．ｐｒｏｔｏｔｙｐｅ．ｔｉｔｌｅ＝３"
	r, err := pm.DetectPayloadResult([]byte(v), PayloadResultOptions{})
	if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || r.Family != ClassProtoPollution || r.Uncertainty&RequiresFieldContext == 0 ||
		!r.Evidence.Localized || !r.Evidence.Decoded || r.Evidence.Start != 0 || r.Evidence.End != len(v) {
		t.Fatalf("lost contextual assignment: %+v %v", r, err)
	}
}

func TestMemberWriteAdmissionScope(t *testing.T) {
	var st ragel.StreamStats
	st.RawByteMask[0] = 1<<'.' | 1<<'='
	st.BytesTotal = 35
	admits := func() bool { var g islandGate; g.observe(&st); return g.memberWrite }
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
	var o islandObserver
	for _, prefix := range []string{"class.classLoader.", "class.module.classLoader.", "class.protectionDomain.classLoader."} {
		raw := strings.ReplaceAll(palettePair, "class.classLoader.", prefix)
		a := memberWriteDecision(o.readView([]byte(raw), morpheme.ModePayload, morpheme.FieldRequest{Layout: true}))
		if !a.recover || a.typedSource || a.family != ClassDeserialization || !a.contextual || !a.percentLiteral || int(a.end) != len(raw) {
			t.Errorf("lost bounded assignment: %+v", a)
		}
	}
	prefix := strings.Split(palettePair, "&")[0]
	for _, v := range []string{prefix, prefix + "&" + prefix, strings.ReplaceAll(palettePair, "classLoader", "renderer"), strings.Replace(palettePair, "classLoader", "classloader", 1), "notes: " + palettePair, palettePair + "&x", strings.Replace(palettePair, "%{tone}", "%2f", 1)} {
		if d := memberWriteDecision(o.readView([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{Layout: true})); d.recover {
			t.Errorf("unbound message %q", v)
		}
	}
}
