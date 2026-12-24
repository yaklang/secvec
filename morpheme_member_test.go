package secvec

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec/morpheme"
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
