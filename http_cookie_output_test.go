//go:build minirehs_regions

package secvec

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// Drive the real field router. The only subscriber with access to the
// source fatals if a discharged field ever reaches it. Adjacent identical
// bytes with distinct roles must not inherit the disposition.
func TestCookieOutputDischargesBeforeVisitor(t *testing.T) {
	b := ragel.NewBuilder()
	b.ObserveLiterals(ragel.LiteralBit{Bit: 0, Text: "blue"})
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	e := getRulesEngine()
	ep := compileHTTPFieldEffects(e)
	for _, spelling := range []string{"mint|leaf", "blue.leaf", "tile.A4-03", "list_01.42399"} {
		for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
			w := &HTTPRegionWorkspace{engine: e, sparseActive: true, rankUntil: 0, effectPlan: ep}
			w.scanner, err = p.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer w.scanner.Close()
			w.receive = w.resolveCookie
			w.context.screen = true
			w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
			w.views.groups = make(map[httpGroup]httpGroupStats)
			raw := []byte(spelling)
			c := screenCookieFields.Read([]byte("shade=" + spelling))
			var event ragel.CookieEvent
			if !c.Next(&event, nil, false) || !event.Value.FormsKnown {
				t.Fatal("missing value")
			}
			for i := 0; i < 6; i++ {
				m := httpFieldMeta{nameBinding: bindingReady}
				m.commitCookieForms(event.Value.Forms)
				switch i {
				case 1:
					m.broken = true
				case 2:
					m.component = httpPair
				case 3:
					m.cookieFragment = true
				case 4:
					m.truncated = true
				}
				w.views.fields = append(w.views.fields, m)
				w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: LocCookie, name: "shade"})
			}
			visits := 0
			w.visit = func(i int, _ []byte, _ *ragel.Scratch) {
				if i == 0 || i == 5 {
					t.Fatalf("committed value reached raw visitor for length %d", len(raw))
				}
				visits++
			}
			if err = w.beginFields(ragel.StreamOptions{CollectMorphology: true}); err != nil {
				t.Fatal(err)
			}
			w.scanner.ReuseEqualRegions()
			for i := range w.views.fields {
				if err = w.scanner.OutputNext(ragel.RegionIdentity{Role: cookieOutputRole(&w.views.fields[i]), RawStart: 100 * i}, false); err != nil {
					t.Fatal(err)
				}
				if ok, err := w.scanner.Push(i, raw); err != nil || !ok {
					t.Fatal(i, err)
				}
			}
			if _, err := w.scanner.Finish(); err != nil {
				t.Fatal(err)
			}
			if visits != 4 || w.zeroSignalSkipped != 2 || w.batchStart != 6 || w.cookieOutput.ready || w.cookieOutput.step.Stage != fielddecision.CookieSettled {
				t.Fatalf("visits %d, skipped %d, batch %d, step %d", visits, w.zeroSignalSkipped, w.batchStart, w.cookieOutput.step.Stage)
			}
			if w.cookieOutput.wire.Start != 500 || w.cookieOutput.wire.End != 500+len(raw) {
				t.Fatal("shared identity lost")
			}
		}
	}
}

func TestCookieTransferWindowEquivalence(t *testing.T) {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvxyz0123456789-_/+"
	r := rand.New(rand.NewSource(40))
	lengths := []int{2, 4, 7, 8, 9, 12, 15, 16, 56, 60, 120, 256, 257, 343, 344, 345, 378, 384, 385}
	var previewed, absent, strict int
	for i := 0; i < 22000; i++ {
		s := make([]byte, lengths[i%len(lengths)])
		for j := range s {
			s[j] = letters[r.Intn(len(letters))]
		}
		if i%11 == 0 {
			s[len(s)-1] = '='
		}
		if i%19 == 0 {
			s[0] = '%'
		}
		if i%23 == 0 && len(s) > 11 {
			copy(s, "sky=")
		}
		src := append([]byte("choice="), s...)
		it := screenCookieFields.Read(src)
		var e ragel.CookieEvent
		if !it.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("missing event %d", i)
		}
		var m httpFieldMeta
		m.commitCookieForms(e.Value.Forms)
		c := m.cookieHead
		if c&cookieHeadKnown == 0 {
			t.Fatalf("unbound field %d", i)
		}
		if (c&cookieEnvelope != 0) != (len(s) >= 3 && string(s[:3]) == "eyJ") ||
			(c&cookieSerialization != 0 && len(s) >= 4) != hasMagicB64OrSerLead(s) ||
			(c&cookieTokenHead != 0) != (s[0] == 'G' || s[0] == '_') {
			t.Fatalf("case or boundary %d", i)
		}
		if m.cleanTransferHint(s) != mayBeCleanEncodedScalar(s) {
			t.Fatalf("preview %d", i)
		}
		if c&cookieTransferPreview != 0 {
			previewed++
		}
		var mask [4]uint64
		mask[0], mask[1] = e.Value.Mask[0], e.Value.Mask[1]
		field := scalarTransfers.Field(s, &mask)
		hex := scalarTransfers.Hex(s)
		if c.transferExcluded(len(s), &mask) {
			absent++
			if len(s) >= 8 && len(s) <= 384 && (hex.Kind() != ragel.NoTransfer || field.Kind() != ragel.NoTransfer) {
				t.Fatalf("incorrect transfer exclusion %d", i)
			}
		}
		if field.Kind() == ragel.Base64Transfer {
			strict++
		}
	}
	if absent == 0 || previewed == 0 || strict == 0 {
		t.Fatal("missing transfer branches")
	}
}

// Check against independent suffix, resource and filename classifiers.
// All values here have a committed framing cut. The full plan still owns
// ambiguous long names, incomplete cuts, attachments and private views.
func TestCookieTerminalClassAndWireLeaf(t *testing.T) {
	rng := rand.New(rand.NewSource(19353))
	const chars = "abcdef349XYZ.1-_"
	for i := 0; i < 12400; i++ {
		n := [...]int{5, 6, 9, 13, 42, 199, 200, 201, 262, 263, 511, 512, 513, 725}[i%14]
		field := make([]byte, n)
		for j := range field {
			field[j] = chars[rng.Intn(len(chars))]
		}
		if i%2 == 0 && n >= 8 {
			suffix := [...]string{".txt", ".jpeg", ".png", ".noted", ".csv", ".data", ".md", ".TXT", ".PSd", ".report", ".", ".."}[i/2%12]
			copy(field[n-len(suffix):], suffix)
		}
		if i%9 == 1 {
			field = []byte(strings.Repeat("a", n-2) + ".1")
		}
		raw := append([]byte("shade="), field...)
		cursor := screenCookieFields.Read(raw)
		var e ragel.CookieEvent
		if !cursor.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("unbound %d", i)
		}
		bits, mask := screenCookieFields.ProjectSpelling(field)
		if e.Value.Forms != bits {
			t.Fatalf("spelling mismatch %d", i)
		}
		var m httpFieldMeta
		m.commitCookieForms(bits)
		hits, _ := extensionTails.Terminal(field)
		if (m.cookieHead&cookieFileClass != 0) != (hits>>suffixDotted != 0) {
			t.Fatalf("terminal mismatch at %d", i)
		}
		off := rng.Intn(len(raw) + 1)
		reader := screenCookieFields.Reader(nil)
		var joined ragel.CookieEvent
		_, ok := reader.Next(raw[:off], false, false, &joined)
		if !ok {
			_, ok = reader.Next(raw[off:], true, false, &joined)
		}
		if !ok || !joined.Value.FormsKnown || joined.Value.Forms != bits {
			t.Fatalf("stream %d split at %d", i, off)
		}
		c := m.cookieContext()
		known := c.wordLeaf(n, mask, field[n-1])
		if known != ((n < 200 || n > 512) && hits>>suffixDotted == 0 && field[n-1] != '.') {
			t.Fatalf("boundary at %d", i)
		}
		if !known {
			continue
		}
		if uploadFilenameMasked(field, false, &mask).family != "" || (*referenceField)(nil).resourcePath(field, &mask).family != "" {
			t.Fatalf("lost proof at %d", i)
		}
		m.truncated = true
		if m.cookieContext().wordLeaf(n, mask, field[n-1]) {
			t.Fatal("truncated wire")
		}
	}
}
