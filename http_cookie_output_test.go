//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

// Independent framing fixture. Source acquisition and layout projection
// are separate; a subscriber never obtains the original buffer.
func testCookieOccurrence(t *testing.T, s *FieldSession, src string, base int, key bool) (layoutReceipt, PVec2x) {
	t.Helper()
	var d layoutReceipt
	var v PVec2x
	var ready bool
	if err := s.ResetHTTP(plans.FlowCookie, base, func(row FieldResult) {
		if key && row.Identity.Part != plans.FlowCookieName || !key && row.Identity.Part != plans.FlowCookieValue {
			return
		}
		v, ready = row.Vector()
		d = recordLayout(&row.Facts, ready)
	}); err != nil {
		t.Fatal(err)
	}
	data := []byte(src)
	if used, err := s.Feed(data, true); err != nil || used != len(data) || !ready {
		t.Fatalf("incomplete delivery %d/%d, err %v, complete %t", used, len(data), err, ready)
	}
	clear(data)
	return d, v
}

// An unrelated literal subscriber exercises both backend implementations.
// This is an independent source, never part of the production handoff.
func testCookieReference(t *testing.T, p *ragel.Program, inputs []string, step int) []ragel.RegionMeta {
	t.Helper()
	scanner, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	got := make([]ragel.RegionMeta, len(inputs))
	seen := make([]bool, len(inputs))
	if err = scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, EnableMorpheme: true, LazyMorpheme: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		i := out.Index()
		if i < 0 || i >= len(inputs) || seen[i] {
			t.Fatal("unexpected delivery", i)
		}
		got[i] = out.Meta()
		seen[i] = true
	}); err != nil {
		t.Fatal(err)
	}
	_ = scanner.SelectEdges(referenceWordEdges)
	_ = scanner.SelectShortLayout(fieldplan.ShortLayout())
	scanner.ReuseEqualRegions()
	for i, text := range inputs {
		if err = scanner.OutputNext(ragel.RegionIdentity{Role: plans.CookieValue, RawStart: i * step}, false); err != nil {
			t.Fatal(err)
		}
		if ok, err := scanner.Push(i, []byte(text)); err != nil || !ok {
			t.Fatal(i, err)
		}
	}
	if _, err = scanner.Finish(); err != nil {
		t.Fatal(err)
	}
	for i, meta := range got {
		if !seen[i] || meta.Width != len(inputs[i]) || meta.RawStart != i*step {
			t.Fatal("shared identity lost", i)
		}
	}
	return got
}

func TestCookieOutputDischargesBeforeVisitor(t *testing.T) {
	b := ragel.NewBuilder()
	b.ObserveLiterals(ragel.LiteralBit{Bit: 0, Text: "blue"})
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	var session FieldSession
	for _, spelling := range []string{"mint|leaf", "blue.leaf", "tile.A4-03", "list_01.42399"} {
		for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
			inputs := make([]string, 6)
			for i := range inputs {
				inputs[i] = spelling
			}
			ref := testCookieReference(t, p, inputs, 100)
			c := cookieplan.ScreenFields().Read([]byte("shade=" + spelling))
			var e ragel.ListEvent
			if !c.Next(&e, nil, false) || !e.Value.FormsKnown {
				t.Fatal("missing value")
			}
			var last layoutReceipt
			var visits, settled, submissions int
			for i, meta := range ref {
				m := memberIdentity(&e, cookieplan.Describe(&e), ragel.ListFormEvidence{}, false)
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
				// Force a previous, transformed field through the same cursor.
				last, _ = testCookieOccurrence(t, &session, "shade=test%20record", 0, false)
				if !last.changed {
					t.Fatal("missing derived reference")
				}
				d, v := testCookieOccurrence(t, &session, "shade="+spelling, meta.RawStart, false)
				// Convert the standalone member origin to the reference value origin.
				d.start -= 6
				d.end -= 6
				d.choose(LocCookie, &m, &v, true)
				last = d
				submissions++
				if d.stage == fielddecision.FieldSettled {
					settled++
					continue
				}
				if d.changed || d.raw != d.view {
					t.Fatal("pending field retained a decoded record")
				}
				if i == 0 || i == 5 {
					t.Fatalf("committed value reached raw visitor for length %d", len(spelling))
				}
				visits++
			}
			if visits != 4 || settled != 2 || submissions != 6 || last.stage != fielddecision.FieldSettled {
				t.Fatalf("visits %d, skipped %d, batch %d, step %d", visits, settled, submissions, last.stage)
			}
			if last.start != 500 || last.end != 500+len(spelling) {
				t.Fatal("shared identity lost")
			}
		}
	}
}

var testSerial = regexp.MustCompile("^(?:" + cookieplan.SerialPattern + ")")

func testTransferPrefix(s []byte) bool {
	n := len(s)
	if n < 8 || n > 384 {
		return false
	}
	if n%2 == 0 && strings.ContainsRune("2367", rune(s[0])) {
		return true
	}
	if n > 344 || n%4 == 1 {
		return false
	}
	h := ragel.Base64Lookahead(s[:8])
	return fieldplan.ScalarTransfers().Groups(&h, 2)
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
		var e ragel.ListEvent
		if !it.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("missing event %d", i)
		}
		var m httpFieldMeta
		m.cookieHead = cookieLeadFacts(e.Value.Forms >> 16)
		c := m.cookieHead
		if c&cookieplan.HeadKnown == 0 {
			t.Fatalf("unbound field %d", i)
		}
		if (c&cookieplan.Envelope != 0) != (len(s) >= 3 && string(s[:3]) == "eyJ") ||
			(c&cookieplan.Serialization != 0 && len(s) >= 4) != (len(s) >= 4 && testSerial.Match(s)) ||
			(c&cookieplan.TokenHead != 0) != (s[0] == 'G' || s[0] == '_') {
			t.Fatalf("case or boundary %d", i)
		}
		if c.transferCandidate(len(s)) != testTransferPrefix(s) {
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
		var e ragel.ListEvent
		if !cursor.Next(&e, nil, false) || !e.Value.FormsKnown {
			t.Fatalf("unbound %d", i)
		}
		bits, mask := cookieplan.ScreenFields().ProjectSpelling(field)
		if e.Value.Forms != bits {
			t.Fatalf("spelling mismatch %d", i)
		}
		var m httpFieldMeta
		m.cookieHead, m.wireForm = cookieLeadFacts(bits>>16), uint16(bits)|formChecked
		hits, _ := extensionTails.Terminal(field)
		if (m.cookieHead&cookieplan.FileClass != 0) != (hits>>suffixDotted != 0) {
			t.Fatalf("terminal mismatch at %d", i)
		}
		off := rng.Intn(len(raw) + 1)
		reader := cookieplan.ScreenFields().Reader(nil)
		var joined ragel.ListEvent
		_, ok := reader.Next(raw[:off], false, false, &joined)
		if !ok {
			_, ok = reader.Next(raw[off:], true, false, &joined)
		}
		if !ok || !joined.Value.FormsKnown || joined.Value.Forms != bits {
			t.Fatalf("stream %d split at %d", i, off)
		}
		c := spellingFact{width: n, mask: mask, complete: true}
		known := c.excludesFile(&m, field[n-1], nil)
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
		if c.excludesFile(&m, field[n-1], nil) {
			t.Fatal("truncated wire")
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
	var session FieldSession
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		w := new(HTTPRegionWorkspace)
		b := &w.frame.batch
		b.regions = &httpRegionBudget{screen: true}
		b.views = &w.views
		b.init()
		raw := []byte("p.Upper=tea; tint=blue; constructor=1; p.Upper=ink")
		var operands [][]byte
		collectTestMembers(b, raw, nil, true, &operands)
		var pending, visited, pairs, settled, settledBytes int
		var roles []string
		for i := range w.views.fields {
			m := &w.views.fields[i]
			key := m.identifier
			switch {
			case key:
				visited++
				if m.cookieName != cookieplan.NameBound {
					t.Fatal("lost identifier")
				}
				if visited == 2 {
					m.broken = true
				}
			case m.component == httpPair:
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
			rawPart := string(operands[i])
			roles = append(roles, rawPart)
			in := rawPart
			if key {
				in += "=item"
			}
			d, v := testCookieOccurrence(t, &session, in, i*100, key)
			d.choose(LocCookie, m, &v, true)
			if d.stage == fielddecision.FieldSettled {
				settled++
				settledBytes += d.raw.width
				continue
			}
			if key && !m.broken {
				t.Fatalf("raw identifier callback at %d", i)
			}
			pending++
		}
		testCookieReference(t, p, roles, 100)
		if visited != 2 || pairs != 1 || pending != 2 || settled != 1 || settledBytes != 7 {
			t.Fatalf("names %d, pairs %d, pending %d, settled names %d, width %d, skipped %d", visited, pairs, pending, settled, settledBytes, settled)
		}
	}
}

func TestCookiePairDischargeHonorsRolesAndLayout(t *testing.T) {
	e := getRulesEngine()
	var session FieldSession
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		spellings := []string{"theme=green", "theme=soft%20mint", "theme=green", "theme=soft%20mint", "theme=green", "theme=green", "theme=soft#", "theme=book%23"}

		ref := testCookieReference(t, p, spellings, 32)
		seen := [8]bool{}
		var fields []httpFieldMeta
		var settled int
		for i, spelling := range spellings {
			m := httpFieldMeta{component: httpPair, nameBinding: bindingRole(vecplan.BindingReady), cookieName: cookieplan.NameBound}
			switch i {
			case 2:
				m.cookieName = 0
			case 3:
				m.cookieName |= cookieplan.NameKey
			case 4:
				m.truncated = true
			case 5:
				m.nameBinding |= bindingRole(vecplan.BindingType)
			}
			d, v := testCookieOccurrence(t, &session, spelling, ref[i].RawStart, false)
			d.choose(LocCookie, &m, &v, true)
			if d.stage == fielddecision.FieldSettled {
				d.apply(&m)
				settled++
			} else {
				if i < 2 {
					t.Fatalf("settled pair reached raw callback %d", i)
				}
				seen[i] = true
			}
			fields = append(fields, m)
		}
		for i := range seen {
			if seen[i] != (i >= 2) {
				t.Fatalf("role or completeness lost at %d", i)
			}
		}
		a, b := fields[0], fields[1]
		if a.shape != DimAlphaIdentPurity+1 || a.fit != .22 || b.shape != DimNaturalTextLike+1 || b.fit != .8 || b.layers != 1 || settled != 2 {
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
				m.cookieHead, m.wireForm = cookieLeadFacts(flags>>16), uint16(flags)|formChecked
				var st ragel.StreamStats
				st.BytesTotal = n
				st.RawTrim.LastByte = wire[n-1]
				for _, c := range wire {
					st.Freq[c]++
					st.RawByteMask[c>>6] |= 1 << (c & 63)
				}
				if !(spellingFact{width: n, mask: st.RawByteMask, complete: true}).excludesFile(&m, st.RawTrim.LastByte, &st) {
					wait++
					continue
				}
				hit++
				if uploadFilenameMasked(wire, false, &st.RawByteMask).family != "" {
					t.Fatalf("lost file proof len %d", n)
				}
				if n >= 200 && n <= 512 {
					clear(st.Freq[:])
					if (spellingFact{width: n, mask: st.RawByteMask, complete: true}).excludesFile(&m, st.RawTrim.LastByte, &st) {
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

// The closed-region reference has an independent terminal and transfer
// subscription; the live field consumes the already compiled ListEvent.
var referenceWordEdges = func() *ragel.EdgePlan {
	var suffix []ragel.Anchor
	for _, ext := range strings.Split(fieldplan.ExecSpellings+"|"+fieldplan.TailSpellings, "|") {
		suffix = append(suffix, ragel.Anchor{Text: "." + ext, FoldASCII: true})
	}
	suffix = append(suffix, ragel.Anchor{Text: "GBMB", Bit: 1})
	masks := [4]uint64(vecplan.LabelAlphabet())
	for i := range masks {
		masks[i] = ^masks[i]
	}
	p := fieldplan.ScalarTransfers()
	v, err := ragel.CompileEdges(ragel.EdgeSpec{MinWidth: 5, MaxWidth: 4096, Reject: masks, Prefix: fieldplan.EncodedStarts(), PrefixBytes: 24, Suffix: suffix, Transfers: []ragel.HeadTest{{Plan: p, Hex: true}, {Plan: p, Strict: true}, {Plan: p, Groups: 2}, {Plan: vecplan.TextTransfers(), UTF8: true}, {Plan: p}}})
	if err != nil {
		panic(err)
	}
	return v
}()
