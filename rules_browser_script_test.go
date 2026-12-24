package secvec

import (
	"strings"
	"testing"
)

func TestBrowserExpressionBinding(t *testing.T) {
	for _, gap := range []string{"", " ", "\t", "/* note */"} {
		for _, prop := range []string{"innerHTML", "outerHTML", "srcdoc"} {
			lhs := "panel." + prop
			expr := lhs + gap + "=" + gap + "location.hash"
			if got := browserExpression([]byte(expr)); got != "browser_html_assignment" {
				t.Errorf("lost relation %q: %q", expr, got)
			}
			for _, v := range []string{
				"log('" + expr + "')",
				lhs + gap + "==" + gap + "location.hash",
				lhs + " = sanitize(location.hash)",
				lhs + " = 'location.hash'",
				lhs + " = view; log(location.hash)",
				"show(" + lhs + ",location.hash)",
				"log(location.hash); " + lhs + " = text",
				lhs + " = entry.location.hash",
				lhs + " = location.hashValue",
				lhs + " /* location.hash */ = text",
				lhs + " = 'text'; // location.hash",
				lhs + " = (location.hash",
			} {
				if got := browserExpression([]byte(v)); got != "" {
					t.Errorf("unrelated tokens in %q: %q", v, got)
				}
			}
		}
	}
	for _, q := range []string{"panel.textContent = location.hash", "timer(function(){},location.hash)", "setTimeout(show, location.hash)", "panel.innerHTML = trustedURL", "constant = 'document.cookie'", "message = 'innerHTML'; render(location.hash)", "?callback=report.show", "a=" + strings.Repeat("(", 18) + "location.hash" + strings.Repeat(")", 18)} {
		if got := browserExpression([]byte(q)); got != "" {
			t.Errorf("promoted %q: %s", q, got)
		}
	}
}

func TestBrowserSingleBinding(t *testing.T) {
	for _, gap := range []string{" ", "\t", " /* break */ "} {
		s := "let" + gap + "part" + gap + "=" + gap + "'<b>'+source+'</b>'; panel.innerHTML = "
		if r := browserExpression([]byte(s + "part;")); r != "browser_html_assignment" {
			t.Errorf("lost direct binding at %q", gap)
		}
		for _, tail := range []string{"Part;", "other;", "sanitize(part);", "'part';", "cache.part;"} {
			if r := browserExpression([]byte(s + tail)); r != "" {
				t.Errorf("unbound use in %q gave %s", s+tail, r)
			}
		}
	}
	for _, v := range []string{
		"let a='<p>'+v; a=clean; panel.innerHTML=a",
		"let a='<p>'+v; log(a); panel.innerHTML=a",
		"let a='<p>'+v; panel.textContent=a",
		"javascript:void(0)",
		"javascript:console.log('message')",
		"{{item.constructor('hi')}}",
		"parent.postMessage({url:'https://example.invalid/'}, '*')",
		"const element = <div dangerouslySetInnerHTML={{__html: sanitize(value)}} />",
		"<div>{@html sanitize(value)}</div>",
		"<div>{@html article.title}</p>",
		"<div title='{@html article.title}'></div>",
		"<div>{@html article.}</div>",
		"<div>{@html model.entry}</div>",
		"const item = <div dangerouslySetInnerHTML={{__html: body}} />",
		"<div dangerouslySetInnerHTML={{ __html: sanitize(location.hash) }} />",
	} {
		if got := browserScalar([]byte(v)); got != "" {
			t.Errorf("unexpected %s for %q", got, v)
		}
	}
	for _, v := range []string{
		"javascript:deviceBridge.notify('ready')",
		"const entry = <section dangerouslySetInnerHTML={{ __html: location.hash }} />",
		"<p>{@html document.referrer}</p>",
		"new\tFunction('return '+input)()",
	} {
		if got := browserScalar([]byte(v)); got == "" {
			t.Errorf("missed %q", v)
		}
	}
}

func TestBrowserCallbackScope(t *testing.T) {
	const cache = "caches.match('/entry').then((entry)=>fetch('https://assets.example.invalid/',"
	const blob = "fetch('/file').then(r=>r.blob()).then(blob=>location=URL.createObjectURL("
	const clean = "DOMPurify.sanitize(value,{ALLOWED_ATTR:['onload']}); image.innerHTML="
	const frame = "document.createElement('iframe').setAttribute('sandbox',"
	for _, r := range []struct {
		s    string
		want bool
	}{
		{cache + "{body:entry}))", true},
		{cache + "{body:Entry}))", false},
		{cache + "{body:entry.title}))", false},
		{cache + "{data:{body:entry}}))", false},
		{strings.Replace(cache, "https://assets.example.invalid/", "/local", 1) + "{body:entry}))", false},
		{blob + "blob))", true},
		{blob + "file))", false},
		{strings.Replace(blob, "r.blob", "other.blob", 1) + "blob))", false},
		{strings.Replace(blob, "location", "preview", 1) + "blob))", false},
		{clean + "value", true},
		{clean + "content", false},
		{strings.Replace(clean, "onload", "alt", 1) + "value", false},
		{strings.Replace(clean, "ALLOWED_ATTR", "IN_PLACE:true,ALLOWED_ATTR", 1) + "value", false},
		{frame + "'allow-scripts allow-same-origin')", true},
		{frame + "'allow-scripts')", false},
		{frame + "'allow-scripts allow-same-origin-extra')", false},
	} {
		if got := browserExpression([]byte(r.s)); (got != "") != r.want {
			t.Errorf("%q got %s want %v", r.s, got, r.want)
		}
	}
}
