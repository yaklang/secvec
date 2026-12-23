package secvec

import "testing"

func TestBrowserExecutionScope(t *testing.T) {
	for _, v := range []string{
		"node.innerHTML=userMarkup",
		"document.writeln(userContent)",
		"setTimeout('panel.innerHTML=location.search',50)",
		"window.setInterval(new URL(window.location).searchParams.get('view'),5)",
		"window[location.hash]()",
		"jQuery(location.search).prependTo('#section')",
	} {
		if got := browserExpression([]byte(v)); got == "" {
			t.Errorf("missed %q", v)
		}
	}
	for _, v := range []string{
		"const userMarkup='today';node.innerHTML=userMarkup", "entry.innerHTML='userInput'",
		"log(userInput);document.writeln(label)", "document.write(sanitize(userInput))",
		"node.textContent=userContent", "document.writeln(userContent.trim())",
		"setTimeout('panel.textContent=location.search',50)",
		"setTimeout(render,'panel.innerHTML=location.search')",
		"log('panel.innerHTML=location.search')",
		"queue.setTimeout('panel.innerHTML=location.search',50)",
		"setTimeout('panel.innerHTML=sanitize(location.hash)',50)",
		"setTimeout(new URL(base).searchParams.get('view'),5)",
		"setTimeout(new URL(location).searchParams.has('page'),5)",
		"window[location.hash]", "window['location.hash']()", "app.window[location.hash]()",
		"window[escape(location.hash)]()", "jQuery(location.search).text('#section')",
		"jQuery(label).prependTo(location.hash)", "window.open('https://example.invalid/','panel.innerHTML=location.hash')",
		"(render(location.search))()", "(new Function('view'))",
	} {
		if got := browserExpression([]byte(v)); got != "" {
			t.Errorf("unrelated %q: %s", v, got)
		}
	}
}
