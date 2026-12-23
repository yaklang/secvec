package secvec

import (
	"strings"
	"testing"
)

func TestComponentPropertyRoles(t *testing.T) {
	const button = `<button className="primary" onClick={handlePreview} type="button">预览</button>`
	const input = `<input value={state.title} onChange={(event) => setTitle(event.target.value)} />`
	for _, v := range []string{button, input,
		`<button type='button' onClick={onNext} className='btn primary'>Next</button>`,
		`<input onChange={e=>setDisplayName(e.currentTarget.value)} value={state.displayName}/>`,
	} {
		if !plainDocumentCollision([]byte(v), ClassXSS) || plainDocumentCollision([]byte(v), ClassPromptInjection) {
			t.Errorf("wrong role for %q", v)
		}
	}
	for _, tc := range [][3]string{
		{button, "handlePreview", "handlePreview()"},
		{button, "handlePreview", "obj.handler"},
		{button, "handlePreview", "handlePreview;next"},
		{button, "className", "class"}, {button, "onClick", "onclick"},
		{button, "onClick", "onClick={second} onClick"},
		{button, ">预览", " formaction='/next'>预览"},
		{button, "预览", "<span>Preview</span>"},
		{input, "event.target", "Event.target"}, {input, "event.target", "another.target"},
		{input, "setTitle", "setName"}, {input, "setTitle", "send"},
		{input, "state.title", "user.title"}, {input, "target.value", "target.innerHTML"},
		{input, ")}", "), extra()}"}, {input, "/>", " onFocus={another}/>"},
		{input, "/>", ">"}, {input, "value={", "value={state.title} value={"},
	} {
		v := strings.Replace(tc[0], tc[1], tc[2], 1)
		if plainHTML([]byte(v)) != "" {
			t.Errorf("unexpected passive role %q", v)
		}
	}
}

func TestPassiveHeadingRequiresIndependentEvidenceCheck(t *testing.T) {
	for _, tc := range []struct {
		v    string
		pass bool
	}{
		{"<html><body><h2>Library</h2></body></html>", true},
		{"<html><body><h2>Library</h1></body></html>", false},
		{"<html><body><h1>Two words</h1></body></html>", false},
		{"<html><body><h2 id='current'>Library</h2></body></html>", false},
		{"<html><body><h1>Library</h1><p>Details</p></body></html>", false},
	} {
		s := newPayloadStream([]byte(tc.v))
		if !s.next() {
			s.close()
			t.Fatal("empty stream")
		}
		check := func(want bool) {
			r := PayloadDetection{Alert: true, Family: ClassPromptInjection}
			if err := r.checkContent(&s); err != nil || r.Alert == want {
				t.Errorf("heading resolution %q alert=%t err=%v", tc.v, r.Alert, err)
			}
		}
		check(tc.pass)
		s.pre.active |= promptOnlyMask
		check(false)
		s.close()
	}
}
