package secvec

import "testing"

func TestBrowserFrameOwnership(t *testing.T) {
	const start = "<iframe src='/preview' "
	const layout = "position:fixed;inset:0;opacity:1%"
	const end = "'></iframe>"
	const paired = "style='pointer-events:auto; opacity:.009; position:absolute"
	const button = "<button style='pointer-events: none;'>Preview</button>"
	frame := func(css string) string { return start + "style='" + css + end }
	for _, v := range []string{
		frame(layout), frame("Opacity:0.010;Left:0;Top:0;POSITION: absolute;"),
		start + "width='200' height='125' style='" + layout + end,
		button + start + paired + end,
	} {
		if got := browserScalar([]byte(v)); got != "transparent_frame_overlay" {
			t.Errorf("missing overlay evidence %q in %q", got, v)
		}
	}
	for _, v := range []string{
		start + paired + end, frame("opacity:0"), frame("opacity:.5;position:fixed;inset:0"),
		frame("opacity:.;position:absolute;inset:0"), frame("position:fixed;inset:0;opacity:0.0101"),
		frame(layout + ";pointer-events:none"), frame(layout + ";left:-100px"),
		frame(layout + ";visibility:hidden"), frame(layout + ";opacity:1"),
		frame(layout + ";height:0"), frame(layout + ";display:none"),
		button + "<br>" + start + paired + end, button + frame("opacity:0;position:absolute"),
		start + "width='1' style='" + layout + end, start + "sandbox style='" + layout + end,
		start + "srcdoc='Preview' style='" + layout + end, start + "hidden style='" + layout + end,
		start + "style='" + layout + "'>", "<div style='" + layout + "'><iframe src='/preview'></iframe></div>",
		"Embed example: " + frame(layout), "<iframe style='" + layout + end,
		"<iframe src='about:blank' style='" + layout + end,
	} {
		if got := browserScalar([]byte(v)); got != "" {
			t.Errorf("unexpected %s for %q", got, v)
		}
	}
}
