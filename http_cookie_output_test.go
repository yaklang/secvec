//go:build minirehs_regions

package secvec

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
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
			w.context.screen = true
			w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
			w.views.groups = make(map[httpGroup]httpGroupStats)
			raw := []byte(spelling)
			c := cookieplan.ScreenFields().Read([]byte("shade=" + spelling))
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
			w.cookieOutput = cookieRecordOutput{plan: w.effectPlan}
			if err = w.scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				// Simulate a preceding field with a decoded record. A raw
				// pending field must publish no part of that projection.
				w.cookieOutput.records[1] = recordProjection{width: 19}
				if w.resolveCookie(out) == ragel.RegionResolved {
					return
				}
				if !w.cookieOutput.ready || w.cookieOutput.records[1] != (recordProjection{}) {
					t.Fatal("pending field retained a decoded record")
				}
				i := out.Index()
				if i == 0 || i == 5 {
					t.Fatalf("committed value reached raw visitor for length %d", len(raw))
				}
				visits++
			}); err != nil {
				t.Fatal(err)
			}
			_ = w.scanner.SelectEdges(wordEdges)
			_ = w.scanner.SelectShortLayout(fieldplan.ShortLayout())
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
			if visits != 4 || w.zeroSignalSkipped != 2 || w.batchStart != 6 || w.cookieOutput.ready || w.cookieOutput.step.Stage != fielddecision.FieldSettled {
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
		it := cookieplan.ScreenFields().Read(src)
		var e ragel.CookieEvent
		if !it.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("missing event %d", i)
		}
		var m httpFieldMeta
		m.commitCookieForms(e.Value.Forms)
		c := m.cookieHead
		if c&cookieplan.HeadKnown == 0 {
			t.Fatalf("unbound field %d", i)
		}
		if (c&cookieplan.Envelope != 0) != (len(s) >= 3 && string(s[:3]) == "eyJ") ||
			(c&cookieplan.Serialization != 0 && len(s) >= 4) != hasMagicB64OrSerLead(s) ||
			(c&cookieplan.TokenHead != 0) != (s[0] == 'G' || s[0] == '_') {
			t.Fatalf("case or boundary %d", i)
		}
		if m.cleanTransferHint(s) != mayBeCleanEncodedScalar(s) {
			t.Fatalf("preview %d", i)
		}
		if c&cookieplan.TransferPreview != 0 {
			previewed++
		}
		var mask [4]uint64
		mask[0], mask[1] = e.Value.Mask[0], e.Value.Mask[1]
		field := fieldplan.ScalarTransfers().Field(s, &mask)
		hex := fieldplan.ScalarTransfers().Hex(s)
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
		cursor := cookieplan.ScreenFields().Read(raw)
		var e ragel.CookieEvent
		if !cursor.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("unbound %d", i)
		}
		bits, mask := cookieplan.ScreenFields().ProjectSpelling(field)
		if e.Value.Forms != bits {
			t.Fatalf("spelling mismatch %d", i)
		}
		var m httpFieldMeta
		m.commitCookieForms(bits)
		hits, _ := extensionTails.Terminal(field)
		if (m.cookieHead&cookieplan.FileClass != 0) != (hits>>suffixDotted != 0) {
			t.Fatalf("terminal mismatch at %d", i)
		}
		off := rng.Intn(len(raw) + 1)
		reader := cookieplan.ScreenFields().Reader(nil)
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

func TestCookieNameFactScope(t *testing.T) {
	for _, key := range []string{"", "p", "p.Upper", "PD", "PCH", "AC:ed11", "eyJ", "EYJ.Lower", "Class.A", "className", "new[", "a.b[c]", "c.ABC", "title\t", "user.name", "相片", "one\xff"} {
		raw := []byte(key + "=sample; piece; tint=navy")
		cur := cookieplan.ScreenFields().Read(raw)
		var event ragel.CookieEvent
		if !cur.Next(&event, nil, false) || event.Equal < 0 {
			t.Fatal("no assignment")
		}
		m := cookieplan.KeyFacts(&event)
		if m&cookieplan.NameBound != 0 {
			if (m&cookieplan.NameKey != 0) != hasPrototypeBytesFold([]byte(key)) {
				t.Fatalf("key %q", key)
			}
			pair := raw[event.Start:event.End]
			if (m&cookieplan.NameTransfer != 0) != (hasMagicB64OrSerLead(pair) || hasCaseSensitiveB64Magic(pair)) {
				t.Fatalf("prefix of %q", key)
			}
			if (m&cookieplan.NameEnvelope != 0) != strings.HasPrefix(key, "eyJ") {
				t.Fatalf("case of %q", key)
			}
		} else if key != "" && !strings.ContainsAny(key, "相片\xff") {
			t.Fatalf("missing ASCII name %q", key)
		}
		if !cur.Next(&event, nil, false) || cookieplan.KeyFacts(&event) != 0 {
			t.Fatal("fragment inherited a name")
		}
		if !cur.Next(&event, nil, false) || cookieplan.KeyFacts(&event) != cookieplan.NameBound {
			t.Fatal("name facts outlived their pair")
		}
	}
}

func TestCookieNameOutputNeverVisitsOriginal(t *testing.T) {
	builder := ragel.NewBuilder()
	builder.ObserveLiterals(fieldplan.PrototypeLiterals()...)
	prog, err := builder.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	e := getRulesEngine()
	facts := compileHTTPFieldEffects(e)
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		w := &HTTPRegionWorkspace{engine: e, sparseActive: true, effectPlan: facts}
		w.scanner, err = p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer w.scanner.Close()
		w.context.screen = true
		w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
		b := &w.frame.batch
		b.regions = &httpRegionBudget{screen: true}
		b.views = &w.views
		b.init()
		raw := []byte("p.Upper=tea; tint=blue; constructor=1; p.Upper=ink")
		extractCookiePairs(raw, raw, string(raw), b, 32)
		b.flushIdentifiers()
		var pending int
		w.cookieOutput = cookieRecordOutput{plan: w.effectPlan}
		if err = w.scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			if w.resolveCookie(out) == ragel.RegionResolved {
				return
			}
			i := out.Index()
			if w.views.fields[i].identifier && !w.views.fields[i].broken {
				t.Fatalf("raw identifier callback at %d", i)
			}
			pending++
		}); err != nil {
			t.Fatal(err)
		}
		_ = w.scanner.SelectEdges(wordEdges)
		_ = w.scanner.SelectShortLayout(fieldplan.ShortLayout())
		w.scanner.ReuseEqualRegions()
		var visited, pairs int
		for i := range w.views.fields {
			m := &w.views.fields[i]
			role := cookieOutputRole(m)
			switch role {
			case cookieNameRole:
				visited++
				if m.cookieName != cookieplan.NameBound {
					t.Fatal("lost identifier")
				}
				if visited == 2 {
					m.broken = true
				}
			case cookiePairRole:
				pairs++
				if m.cookieName&cookieplan.NameKey == 0 {
					t.Fatal("lost pair key")
				}
			default:
				if m.cookieName != 0 {
					t.Fatal("value borrowed key")
				}
				continue
			}
			if err = w.scanner.OutputNext(ragel.RegionIdentity{Role: role, RawStart: 100 * i}, false); err != nil {
				t.Fatal(err)
			}
			if ok, err := w.scanner.Push(i, b.rawSlices[i]); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err = w.scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		if visited != 2 || pairs != 1 || pending != 2 || w.totals.identifiers != 1 || w.totals.identifierBytes != 7 || w.zeroSignalSkipped != 1 {
			t.Fatalf("names %d, pairs %d, pending %d, settled names %d, width %d, skipped %d", visited, pairs, pending, w.totals.identifiers, w.totals.identifierBytes, w.zeroSignalSkipped)
		}
	}
}

func TestCookiePairDischargeHonorsRolesAndLayout(t *testing.T) {
	e := getRulesEngine()
	ep := compileHTTPFieldEffects(e)
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		w := &HTTPRegionWorkspace{engine: e, sparseActive: true, effectPlan: ep}
		var err error
		w.scanner, err = p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer w.scanner.Close()
		w.context.screen = true
		w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
		w.views.groups = make(map[httpGroup]httpGroupStats)
		spellings := []string{"theme=green", "theme=soft%20mint", "theme=green", "theme=soft%20mint", "theme=green", "theme=green", "theme=soft#", "theme=book%23"}
		seen := [8]bool{}
		w.cookieOutput = cookieRecordOutput{plan: w.effectPlan}
		if err = w.scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, EnableMorpheme: true, LazyMorpheme: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			if w.resolveCookie(out) == ragel.RegionResolved {
				return
			}
			i := out.Index()
			if i < 2 {
				t.Fatalf("settled pair reached raw callback %d", i)
			}
			seen[i] = true
		}); err != nil {
			t.Fatal(err)
		}
		_ = w.scanner.SelectEdges(wordEdges)
		_ = w.scanner.SelectShortLayout(fieldplan.ShortLayout())
		w.scanner.ReuseEqualRegions()
		for i, s := range spellings {
			m := httpFieldMeta{component: httpPair, nameBinding: bindingReady, cookieName: cookieplan.NameBound}
			switch i {
			case 2:
				m.cookieName = 0
			case 3:
				m.cookieName |= cookieplan.NameKey
			case 4:
				m.truncated = true
			case 5:
				m.nameBinding |= bindingType
			}
			w.views.fields = append(w.views.fields, m)
			w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: LocCookie, name: "theme"})
			if err = w.scanner.OutputNext(ragel.RegionIdentity{Role: cookiePairRole, RawStart: i * 32}, false); err != nil {
				t.Fatal(err)
			}
			if ok, err := w.scanner.Push(i, []byte(s)); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err = w.scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		for i := range seen {
			if seen[i] != (i >= 2) {
				t.Fatalf("role or completeness lost at %d", i)
			}
		}
		a, b := w.views.fields[0], w.views.fields[1]
		if a.shape != DimAlphaIdentPurity+1 || a.fit != .22 || b.shape != DimNaturalTextLike+1 || b.fit != .8 || b.layers != 1 || w.zeroSignalSkipped != 2 {
			t.Fatalf("shape %d %d fit %g %g depth %d", a.shape, b.shape, a.fit, b.fit, b.layers)
		}
	}
}

func TestRankedFilenameExclusion(t *testing.T) {
	hit, wait := 0, 0
	for _, n := range []int{5, 199, 200, 201, 511, 512, 513} {
		for _, tail := range []string{".txt", ".", "-v2", ".7", ".jpg", ".php", ".html", ".01"} {
			if len(tail) >= n {
				continue
			}
			for _, base := range []string{"aA", "0123456789abcdefghijklmnoPQRSTUv"} {
				wire := []byte(strings.Repeat(base, n)[:n-len(tail)] + tail)
				flags, _ := cookieplan.ScreenFields().ProjectSpelling(wire)
				m := httpFieldMeta{component: httpValueOnly}
				m.commitCookieForms(flags)
				var st ragel.StreamStats
				st.BytesTotal = n
				st.RawTrim.LastByte = wire[n-1]
				for _, c := range wire {
					st.Freq[c]++
					st.RawByteMask[c>>6] |= 1 << (c & 63)
				}
				if !m.cookieContext().excludesFilename(&st) {
					wait++
					continue
				}
				hit++
				if uploadFilenameMasked(wire, false, &st.RawByteMask).family != "" {
					t.Fatalf("lost file proof len %d", n)
				}
				if n >= 200 && n <= 512 {
					clear(st.Freq[:])
					if m.cookieContext().excludesFilename(&st) {
						t.Fatal("unknown histogram")
					}
				}
			}
		}
	}
	if hit == 0 || wait == 0 {
		t.Fatal("missing decision branch")
	}
}
