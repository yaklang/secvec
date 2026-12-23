package secvec

import (
	"strings"
	"testing"
)

const codeExample = "<h2>Widget</h2>\n<pre><code>&lt;svg title='help'&gt;</code></pre>\n"
const regionAction = "<svg onload='confirm(19)'>"

func TestMarkupRegionBoundaries(t *testing.T) {
	for _, action := range []string{
		regionAction,
		"<script>node.innerHTML = location.search</script>",
		"<script>const qs = new URLSearchParams(location.search);const r=qs.get('page');panel.innerHTML=r;</script>",
	} {
		for _, prefix := range []string{codeExample, "<!doctype html><p>Note</p>", "<script type='text/plain'>inactive</script>", "<!-- <img alt='>'> -->"} {
			s := prefix + action + "<p>End</p>"
			if a, z := activeMarkupRegion([]byte(s)); a != len(prefix) || z != a+len(action) {
				t.Errorf("range %d..%d for %q", a, z, s)
			}
		}
	}
	for _, s := range []string{
		codeExample, "<pre>" + regionAction + "</pre>", "<code>" + regionAction + "</code>", "<template>" + regionAction + "</template>",
		"<!-- " + regionAction + " -->", "<textarea>" + regionAction + "</textarea>", "<title>" + regionAction + "</title>",
		"<div title=\"" + regionAction + "\">", "<script type='application/json'>\"" + regionAction + "\"</script>",
		"<p>example</p>\n\x60\x60\x60html\n" + regionAction + "\n\x60\x60\x60",
		"<p>example</p><script>const s=location.search;node.innerHTML='<b>'+safe+'</b>';</script>",
		"<script>const qs=new URLSearchParams(location.search);const r=other.get('page');panel.innerHTML=r;</script>",
		"<script>const qs=new URLSearchParams(location.search);const r=qs.get('page');panel.innerHTML=sanitize(r);</script>",
		"<script>const qs=new URLSearchParams(location.search);const r=qs.get('page');next();panel.innerHTML=r;</script>",
		"<script src='local.js'>panel.innerHTML=location.search</script>",
		"<script>node.textContent=location.search</script>", "<script>node.innerHTML=location.search",
		"<script>const s=location.search;fetch('https://assets.example.invalid/' + theme)</script>",
		"<img alt='unterminated>" + regionAction, "<p>\x00</p>" + regionAction,
		"<p>" + strings.Repeat("x", maxMarkupRegion) + "</p>" + regionAction,
	} {
		if a, z := activeMarkupRegion([]byte(s)); a != 0 || z != 0 {
			t.Errorf("spurious action %d..%d for %.100q", a, z, s)
		}
	}
}

func TestDocumentMarkupRange(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, 6, 18} {
		prefix := strings.Repeat(codeExample, count)
		raw := prefix + regionAction + "<p>End</p>"
		r, err := m.DetectPayload([]byte(raw))
		if err != nil || !r.Alert || r.Family != ClassXSS || r.ScannedBytes != len(raw) || !r.Evidence.Localized ||
			r.Evidence.ByteStart != len(prefix) || r.Evidence.ByteEnd != len(prefix)+len(regionAction) || r.Evidence.Index < 0 || r.Evidence.Index >= r.Segments {
			t.Errorf("count %d family %s alert %t segments %d evidence %+v err %v", count, r.Family, r.Alert, r.Segments, r.Evidence, err)
		}
	}
}

func TestMarkupRegionTemplateScope(t *testing.T) {
	const body = "{{ $eval('confirm(3)') }}"
	const label = "<section data-ng-app='preview'>" + body + "</section>"
	const unbound = "<div ng-non-bindable><div></div>" + label + "</div>"
	for _, lead := range []string{codeExample, unbound, "<pre ng-non-bindable>example</pre>", "<input ng-non-bindable>", "<script src='/widget.js'></script>"} {
		s := lead + label + "<p>Caption</p>"
		a, z := activeMarkupRegion([]byte(s))
		if a != len(lead) || z != a+len(label) {
			t.Errorf("wrong binding for %q at %d..%d", s, a, z)
		}
	}
	for _, s := range []string{
		unbound, "<div ng-app ng-non-bindable>" + body + "</div>",
		"<code>" + label + "</code>", "<template>" + label + "</template>",
		"<div ng-app></div><section>" + body + "</section>", "<div ng-app>" + body + "</article>",
		"<div ng-app>{{ $eval('title') }}</div>", "<main ng-app>{{ heading }}</main>",
		"<section ng-app>" + body, "<p ng-app>" + body + " extra</p>",
		"<div ng-app ng-app>" + body + "</div>", "<script ng-app>" + body + "</script>",
	} {
		if _, z := activeMarkupRegion([]byte(s)); z != 0 {
			t.Errorf("unbound interpolation in %q", s)
		}
	}
	if _, z := activeMarkupRegion([]byte("<div ng-non-bindable>" + regionAction + "</div>")); z == 0 {
		t.Error("template setting suppressed native event")
	}
}
