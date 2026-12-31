package secvec

import (
	"strings"
	"testing"
)

func TestPayloadTypeDisplay(t *testing.T) {
	const header = "    def __repr__(self):\n        return "
	const label = `"<{}: {}>".format(self.__class__.__name__, self.label)`
	const item = `f"<{self.__class__.__qualname__}: item={self.item!r}>"`
	check := func(text string, want bool) {
		t.Helper()
		contractBehavior(t, []byte(text), func(s *contractInterval) {
			if got := s.explained(payloadChainClass(&s.z.plan.ids, s.z.seed.sum.dominantChainID)); got != want {
				t.Fatalf("display=%v, want %v for %q", got, want, text)
			}
			if want {
				s.z.seed.sum.needleRelFrom++
				if s.explained(payloadChainClass(&s.z.plan.ids, s.z.seed.sum.dominantChainID)) {
					t.Fatal("accepted a different source interval")
				}
			}
		})
	}
	for _, expr := range []string{label, item, `"<%s: %r>" % (self.__class__.__name__, self.box.label)`} {
		text := header + expr
		check(text, true)
		check(strings.Replace(text, "__repr__", "__str__", 1), true)
		check(text[:len(text)-1], false)
		check(text+" + count", false)
		check(strings.Replace(text, "self.", "other.", 1), false)
		check(strings.Replace(text, "__class__", "__class__()", 1), false)
		check(strings.Replace(text, "__class__", "__class__.other", 1), false)
		check(strings.Replace(text, "__repr__", "measure", 1), false)
		check(strings.Replace(text, "(self)", "(other)", 1), false)
		check(strings.Replace(text, "        return", "    return", 1), false)
	}
	for _, bad := range []string{
		strings.Replace(label, "self.label", "self.label()", 1),
		strings.Replace(label, "self.label", "self.__class__.__name__", 1),
		strings.Replace(label, "self.label", "other.label", 1),
		strings.Replace(label, "{}", "{item}", 1),
		strings.Replace(label, "{}", "%s", 1),
		strings.Replace(label, "{}", "{}:{}", 1),
		strings.Replace(label, "__name__", "__name__.other", 1),
		strings.Replace(label, "__name__", "title", 1),
		strings.Replace(label, "format", "format_map", 1),
		strings.Replace(item, "!r", "!u", 1),
		strings.Replace(item, "self.item", "self.item[0]", 1),
		label + "\n    return value",
	} {
		check(header+bad, false)
	}
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	v := []byte(header + label)
	r, err := m.DetectPayload(v)
	if err != nil || r.Incomplete || r.Alert || r.Review || r.Source != PayloadFromContext || r.ScannedBytes != len(v) {
		t.Fatalf("alert=%v review=%v coverage=%d source=%v err=%v", r.Alert, r.Review, r.ScannedBytes, r.Source, err)
	}
}
