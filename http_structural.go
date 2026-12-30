//go:build minirehs_regions

package secvec

import (
	"errors"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// HTTPStructureMode selects optional structural observation. Fast scalar
// lanes keep their existing arithmetic projections in every mode.
type HTTPStructureMode uint8

const (
	HTTPStructureOff       HTTPStructureMode = iota
	HTTPStructureSelected                    // use framing hints and a bounded prefix
	HTTPStructureAll                         // every nontrivial lane
	HTTPStructureAdaptive                    // strong opener, only suggested grammars
	HTTPStructureContainer                   // adaptive hints within structured body containers
)

// ParseHTTPStructureMode accepts the same modes as the offline exporters.
func ParseHTTPStructureMode(s string) (HTTPStructureMode, error) {
	switch s {
	case "", "off":
		return HTTPStructureOff, nil
	case "container":
		return HTTPStructureContainer, nil
	case "adaptive":
		return HTTPStructureAdaptive, nil
	case "selected":
		return HTTPStructureSelected, nil
	case "all":
		return HTTPStructureAll, nil
	}
	return HTTPStructureOff, errors.New("secvec: invalid HTTP structure mode")
}

// HTTPStructureOptions describes the optional syntax budget. MaxFields
// and MaxBytes apply only to the observer per request (zero for no
// additional cap). The per-track limits use minirehs defaults when zero.
// Visit receives detached values for observed fields, including evictions.
// It runs synchronously, in scan completion order. Do not reenter w.
// Adaptive and container modes default to 512 bytes and 128 tokens per track.
// Deferred and limited observations never indicate that a field is safe.
type HTTPStructureOptions struct {
	Mode                HTTPStructureMode
	MaxFields, MaxBytes int
	Track               ragel.SyntaxOptions
	Visit               func(index int, structure StructureProjection)
	// VisitInterpretation receives raw first, then the declared and
	// requested alternative readings once in FieldEncoding order for
	// each observed field. It enables FieldProfile. The index, timing
	// and coordinate system are the same as for Visit.
	VisitInterpretation func(index int, view Interpretation)
	// VisitFacts borrows the committed grammar, interpretations and field
	// role. It never enables additional transforms. Capture to retain them.
	VisitFacts func(index int, facts StructureFacts)
	// CookiePercent extends percent observation to simple cookie
	// values outside the existing argument plans. Both keep '+' literal.
	// The wire cookie remains authoritative unless the application's
	// encoding is known. See StructureProjection.FieldIsHypothesis.
	CookiePercent bool
}

// HTTPStructureStats accounts for structure collection before ranking.
// Raw for a field means bytes submitted after HTTP framing, dechunking,
// MIME decoding and application/x-www-form-urlencoded plus substitution.
// An unchanged field layer aliases raw. Its counts are logical view lengths.
type HTTPStructureStats struct {
	Admitted, Scalar, Deferred, BudgetSkipped, Observed int
	Limited, FieldErrors, MapLimits, Retained           int
	Bytes, Processed                                    [structureTracks]uint64
	SharedFields                                        int
}

// HTTPInnerStats counts fields once regardless of how many tracks or
// carriers matched. Retained counts matched fields that survived ranking.
type HTTPInnerStats struct {
	Observed, WithRegions, Matched, Limited, Retained int
}

type httpStructures struct {
	replay               rankObservations
	buffers              structureBuffers
	facts                ragel.SyntaxFacts
	readings             ragel.Interpretations
	options              HTTPStructureOptions
	stats                HTTPStructureStats
	global               StructuralVector
	inner                InnerVector
	innerStats           HTTPInnerStats
	values, names        []*StructureProjection
	current              *StructureProjection
	index, used, enabled int
	xml                  bool
}

func (w *HTTPRegionWorkspace) SetStructureOptions(o HTTPStructureOptions) error {
	if w == nil || o.Mode > HTTPStructureContainer || o.MaxFields < 0 || o.MaxBytes < 0 || o.Track.Field != ragel.FieldIdentity || o.Track.SuffixStart != 0 {
		return errors.New("secvec: invalid HTTP structure options (field decoding is selected by HTTP framing)")
	}
	if o.Mode == HTTPStructureOff {
		if w.scanner != nil && w.structure != nil {
			if err := w.scanner.SetSyntaxPlan(nil); err != nil {
				return err
			}
		}
		w.structure = nil
		return nil
	}
	if o.Track.Languages == 0 {
		o.Track.Languages = ragel.SyntaxAll
	}
	if o.VisitInterpretation != nil {
		o.Track.FieldProfile = true
	}
	if _, err := ragel.NewSyntaxState(o.Track, nil); err != nil {
		return err
	}
	if w.scanner != nil {
		if err := w.scanner.SetLexicalPlan(w.structurePlan); err != nil {
			return err
		}
	}
	w.structure = &httpStructures{options: o, index: -1}
	return nil
}

// StructureSummary returns the component-wise peaks over all observed
// fields before selection, plus the coverage of this optional projection.
// Read results only after a successful detection or selection, and before
// changing options, reusing or closing the workspace.
// It has no effect on the detector's global or local classifiers.
func (w *HTTPRegionWorkspace) StructureSummary() (StructuralVector, HTTPStructureStats) {
	if w == nil || w.structure == nil {
		return StructuralVector{}, HTTPStructureStats{}
	}
	return w.structure.global, w.structure.stats
}

// StructureStats returns the same counters without copying the vector.
func (w *HTTPRegionWorkspace) StructureStats() HTTPStructureStats {
	if w == nil || w.structure == nil {
		return HTTPStructureStats{}
	}
	return w.structure.stats
}

// InnerSummary returns peaks before selection and coverage counts.
// Enable it through HTTPStructureOptions.Track.InnerLanguages.
func (w *HTTPRegionWorkspace) InnerSummary() (InnerVector, HTTPInnerStats) {
	if w == nil || w.structure == nil {
		return InnerVector{}, HTTPInnerStats{}
	}
	return w.structure.inner, w.structure.innerStats
}

// RegionStructure returns a detached projection by ranked position in
// Regions.Fields, with the same lifetime rules as StructureSummary.
// The bool is false for a scalar or an unobserved field.
func (w *HTTPRegionWorkspace) RegionStructure(position int) (StructureProjection, bool) {
	p, ok := w.borrowRegionStructure(position)
	if p == nil {
		return StructureProjection{}, false
	}
	return *p, ok
}

// Internal scoring only reads the current slot. Public callers still
// receive their own value, and no pointer survives a workspace reset.
func (w *HTTPRegionWorkspace) borrowRegionStructure(position int) (*StructureProjection, bool) {
	if w == nil || w.structure == nil || uint(position) >= uint(len(w.out)) {
		return nil, false
	}
	ranks := w.top.Finish()
	pool := w.structure.values
	if w.out[position].Identifier {
		position -= len(ranks)
		ranks = w.identifiers.top.Finish()
		pool = w.structure.names
	}
	if uint(position) >= uint(len(ranks)) || uint(ranks[position].Slot) >= uint(len(pool)) {
		return nil, false
	}
	p := pool[ranks[position].Slot]
	if p == nil {
		return nil, false
	}
	return p, p.Tracks[StructureRaw].Present
}

func (h *httpStructures) begin(n int, ct string) {
	h.index, h.used, h.enabled = -1, 0, 0
	h.values, h.names = h.values[:0], h.names[:0]
	h.global = StructuralVector{}
	h.inner, h.innerStats = InnerVector{}, HTTPInnerStats{}
	h.stats = HTTPStructureStats{Admitted: n}
	media, _, _ := strings.Cut(ct, ";")
	media = strings.TrimSpace(media)
	h.xml = media == "text/xml" || media == "application/xml" || len(media) >= 4 && media[len(media)-4:] == "+xml"
}

func reduceNamedSelectionLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceNamedSelection(reg, t)
}
func reduceArgumentLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceArgument(reg, t)
}
func reduceHistoryURLLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceHistoryURL(reg, t)
}
func reduceLabelsLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceLabels(reg, t)
}
func reduceBoundEventLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceBoundEvent(reg, t)
}
func reduceScriptFragmentLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, _ []byte, _ bool) {
	reduceScriptFragment(reg, t)
}

func (w *HTTPRegionWorkspace) structurePlan(i int) (ragel.SyntaxOptions, ragel.LexicalReducer) {
	o, reduce := w.fieldPlan(i)
	if w.budget.business != nil && reduce == nil && w.namedSelection(i) {
		if o.Languages == 0 {
			w.views.fields[i].privateSyntax = true
			o = ragel.SyntaxOptions{Languages: ragel.SyntaxTokens, Field: argumentEncoding(w.frame.batch.slots[i].loc, &w.views.fields[i]), MaxBytes: fieldplan.MaxArgumentBytes, MaxTokens: fieldplan.MaxArgumentBytes}
		}
		reduce = reduceNamedSelectionLexical
	}
	return o, reduce
}

func (w *HTTPRegionWorkspace) fieldPlan(i int) (ragel.SyntaxOptions, ragel.LexicalReducer) {
	h := w.structure
	f := &w.frame.batch.slots[i]
	b := w.frame.batch.rawSlices[i]
	m := &w.views.fields[i]
	// A mandatory field proof and an optional observer can share a
	// lane. If the observer's budget or language mask is incompatible,
	// collect only the private proof. Observation never changes a vote.
	var required ragel.SyntaxOptions
	var reduce ragel.LexicalReducer
	localEligible := h == nil && w.budget.business == nil
	if m.dotQuote && f.loc == LocBody && m.container == httpJSON && m.component == httpValueOnly && !m.broken && !m.conflict && !m.identifier && !m.literal && len(b) <= 1024 {
		required = ragel.SyntaxOptions{Languages: ragel.SyntaxPromQL, Field: ragel.FieldJSONString, MaxBytes: 1024, LocalField: localEligible}
		m.privateSyntax = true
	}
	if m.argument != 0 && !m.privateSyntax {
		n := max(fieldplan.MaxArgumentBytes, len(b))
		localField := localEligible && !(f.loc == LocHeader || f.loc == LocCookie && m.argument != ragel.SyntaxJSON || m.boundEvent)
		required = ragel.SyntaxOptions{Languages: m.argument, Field: argumentEncoding(f.loc, m), MaxBytes: n, MaxTokens: n, LocalField: localField}
		m.privateSyntax = true
		reduce = reduceArgumentLexical
		if m.historyURL && m.argument == ragel.SyntaxTokens {
			reduce = reduceHistoryURLLexical
		} else if m.argument == argumentWeb {
			reduce = reduceWebArgumentLexical
			required.ResourceRelations = true
			required.HTMLAttributes = pluginArgument(f.value) || imgMediaArgument(f.value)
			required.Vocabulary = argumentSyntaxVocab
		} else if m.argument == argumentLookup {
			reduce = reduceElementLookupLexical
		} else if m.argument == ragel.SyntaxJSON {
			reduce = reduceLabelsLexical
			if m.boundEvent || m.eventCandidate {
				reduce = reduceBoundEventLexical
			}
		} else if m.argument == ragel.SyntaxSQL {
			reduce = reduceSQLArgumentLexical
		} else if m.argument == ragel.SyntaxJavaScript {
			// Give markup precedence over standalone text in every mode.
			// Extra HTML observation must not change which calls bind.
			required.Languages = argumentWeb
			reduce = reduceScriptFragmentLexical
		}
	}
	if h == nil {
		return required, reduce
	}
	cfg := &h.options
	xml := h.xml && f.loc == LocBody && m.container == httpOpaque
	if cfg.Mode == HTTPStructureSelected && !xml && !structureCandidate(f, m, b) {
		h.stats.Deferred++
		return required, reduce
	}
	o := cfg.Track
	if w.semantic != nil && w.semantic.values == nil && w.semantic.projection&httpNeedsTeacher != 0 {
		w.semantic.plan.observers(&o)
	}
	// A prefix hint alone cannot establish the XML attribute dialect.
	o.XMLAttributes = o.XMLAttributes && xml
	if cfg.Mode == HTTPStructureAdaptive || cfg.Mode == HTTPStructureContainer {
		var hint ragel.SyntaxLanguage
		switch {
		case xml:
			hint = ragel.SyntaxXML
		case cfg.Mode == HTTPStructureContainer && (f.loc != LocBody || m.container != httpJSON):
			h.stats.Deferred++
			return required, reduce
		case m.dotQuote:
			hint = ragel.SyntaxPromQL
		case m.quotedRecord || m.argument == ragel.SyntaxJSON:
			hint = ragel.SyntaxJSON
		case len(b) >= 6 && !m.literal && !m.filename && !m.identifier:
			hint = ragel.SyntaxHint(b[:min(12, len(b)-1)])
		}
		o.Languages &= hint
		if o.Languages == 0 {
			h.stats.Deferred++
			return required, reduce
		}
		if o.MaxBytes == 0 {
			o.MaxBytes = 512
		}
		if o.MaxTokens == 0 {
			o.MaxTokens = 128
		}
	}
	limit := o.MaxBytes
	if limit == 0 {
		limit = 8192
	}
	size := min(len(b), limit)
	tokens := o.MaxTokens
	if tokens == 0 {
		tokens = 1024
	}
	// A smaller optional mapping must never truncate a required field
	// proof. With larger budgets nativeFieldMapped enforces the original
	// proof limit while still exposing the extended map to the observer.
	shortMap := required.Field != ragel.FieldIdentity && o.MaxFieldEdits > 0 && o.MaxFieldEdits < ragel.MaxSyntaxEdits &&
		len(b)/2 > o.MaxFieldEdits // every JSON or percent escape consumes at least two bytes
	if cfg.MaxFields > 0 && h.enabled >= cfg.MaxFields || cfg.MaxBytes > 0 && size > cfg.MaxBytes-h.used ||
		m.privateSyntax && (shortMap || size < len(b) || tokens < len(b) ||
			required.Languages != ragel.SyntaxTokens && (o.Languages&required.Languages != required.Languages || o.MaxDepth > 0 && o.MaxDepth != 16)) {
		h.stats.BudgetSkipped++
		return required, reduce
	}
	m.privateSyntax = false
	h.used += size
	h.enabled++
	if xml && o.Languages&ragel.SyntaxXML != 0 {
		o.Languages = ragel.SyntaxXML
	}
	o.XMLContent = o.XMLContent && xml
	o.SQLRelations = o.SQLRelations && o.Languages&ragel.SyntaxSQL != 0
	o.HTMLAttributes = required.HTMLAttributes || o.HTMLAttributes && o.Languages&ragel.SyntaxHTML != 0
	o.ResourceRelations = required.ResourceRelations || o.ResourceRelations && o.Languages&(ragel.SyntaxHTML|ragel.SyntaxCSS) != 0
	o.Vocabulary = required.Vocabulary
	if o.Vocabulary == nil && (o.HTMLAttributes || o.ResourceRelations) {
		o.Vocabulary = argumentSyntaxVocab
	}
	o.MarkupRelations = o.MarkupRelations && o.Languages&(ragel.SyntaxHTML|ragel.SyntaxXML) != 0
	o.JavaScriptRelations = o.JavaScriptRelations && o.Languages&ragel.SyntaxJavaScript != 0
	if !m.broken && !m.conflict && !m.identifier && m.component == httpValueOnly {
		switch {
		case f.loc == LocPath || argumentEncoding(f.loc, m) == ragel.FieldPercent ||
			cfg.CookiePercent && f.loc == LocCookie && !m.filename && !m.overflow && !m.truncated:
			// The form parser has already handled '+' exactly once.
			o.Field = ragel.FieldPercent
		case f.loc == LocBody && m.container == httpJSON && !m.literal:
			o.Field = ragel.FieldJSONString
		}
	}
	// Narrow only private whole-field ranking. Public observations and
	// suffix exports expose failed and unchanged readings too. A nonzero
	// declared bit keeps the independent raw profile when it is the only
	// remaining interpretation. The declared view is always validated.
	if w.semantic != nil && w.semantic.values == nil && cfg.VisitInterpretation == nil && o.SuffixStart == 0 {
		if !m.semanticValue() {
			if !featureplan.Eager {
				// Preserve all language tracks, declared decoding, source
				// mappings and reducers used by the native detector.
				o.FieldAlternatives, o.FieldProfile, o.FieldGrams = 0, false, false
			}
		} else if m.observed&segmentInspected != 0 && len(b) == len(f.value) && size == len(b) {
			o.FieldAlternatives &= m.observed.wholeReadings(len(b))
			if o.Field != ragel.FieldIdentity {
				o.FieldAlternatives |= 1 << o.Field
			}
			o.FieldProfile = true
		}
	}
	// A paired field keeps its original native evidence and ranking.
	// Only observe an independent suffix for an exact name=value split.
	if w.semantic != nil && w.semantic.values != nil && o.FieldAlternatives != 0 &&
		m.component == httpPair && !m.broken && !m.conflict && !m.overflow && !m.truncated && !m.unfolded && !m.noTrack && !m.identifier && !m.filename && !m.literal &&
		(f.loc == LocQuery || f.loc == LocBody && m.container == httpForm || f.loc == LocCookie) &&
		len(f.value) > 0 && len(f.name)+1+len(f.value) == len(b) && len(f.name)+1 < limit && b[len(f.name)] == '=' {
		o.SuffixStart = len(f.name) + 1
	}
	if cfg.VisitInterpretation != nil && o.Field != ragel.FieldIdentity {
		o.FieldAlternatives |= 1 << o.Field
	}
	return o, reduce
}

// An optional observer can retain more source coordinates than the
// native detector. Extending its budget cannot authorize a new proof.
func nativeFieldMapped(field *ragel.FieldSyntax, enc ragel.FieldEncoding) bool {
	return field != nil && field.Encoding == enc && field.ErrorAt == -1 && !field.MapLimited &&
		field.EditRuns() <= ragel.MaxSyntaxEdits && field.Summary != nil
}

// A small look at the ends avoids starting six grammars for every host,
// cookie identifier and filename. This affects observation only.
func structureCandidate(f *httpParamRef, m *httpFieldMeta, b []byte) bool {
	if m.broken || m.conflict || m.quotedRecord || m.escapedLetters || m.layoutEscapes > 0 || m.component == httpPair {
		return true
	}
	if len(b) < 4 || m.literal || m.filename {
		return false
	}
	if f.loc == LocHeader && recurringHeader(f.name) {
		return false
	}
	if m.formPlus {
		return true
	}
	switch b[len(b)-1] {
	case '>', ')', '}', ']', ';', '\'', '"':
		return true
	}
	for _, c := range b[:min(8, len(b)/2)] {
		switch c {
		case '<', '[', '{', '"', '\'', 96, '\\', '(', '=', '%', ';', '&':
			return true
		}
	}
	return false
}

func (w *HTTPRegionWorkspace) observeStructure(i int) {
	h := w.structure
	if w.views.fields[i].privateSyntax || !h.facts.Raw.Summary.Present() {
		return
	}
	h.index = i
	if h.current == nil {
		h.current = new(StructureProjection)
	}
	p := h.current
	f, m := &w.frame.batch.slots[i], &w.views.fields[i]
	facts := StructureFacts{
		syntax: h.facts, readings: h.readings,
		domain: structureDomain{
			index: i, location: f.loc, field: true,
			cookieHypothesis:  f.loc == LocCookie && m.argument == 0 && h.options.CookiePercent,
			privateAttributes: !h.options.Track.HTMLAttributes,
			pair:              m.component == httpPair, name: m.component == httpNameOnly || m.identifier, file: m.modelFilename(),
			container: modelFraming(m.container), depth: m.depth, partial: m.broken || m.conflict || m.overflow || m.truncated, formPlus: m.formPlus,
		},
	}
	if h.replay.active {
		h.replay.current = facts.domain
	}
	facts.projectWith(&h.buffers.input, p)
	v := &p.Vector
	for j, x := range v {
		h.global[j] = max(h.global[j], x)
	}
	if p.Inner.Tracks[StructureRaw].Present {
		h.observeInner(&p.Inner)
	}
	a := &h.stats
	a.Observed++
	for k := range p.Tracks {
		a.Bytes[k] += p.Tracks[k].Bytes
		a.Processed[k] += uint64(p.Tracks[k].Processed)
	}
	if p.Limited() {
		a.Limited++
	}
	if p.FieldErrorAt >= 0 {
		a.FieldErrors++
	}
	if p.MapLimited {
		a.MapLimits++
	}
	if h.facts.Shared {
		a.SharedFields++
	}
	if emit := h.options.VisitFacts; emit != nil {
		emit(i, facts)
	}
	if f := h.options.Visit; f != nil {
		f(i, *p)
	}
	if f := h.options.VisitInterpretation; f != nil {
		visitInterpretations(h.buffers.viewStorage(), &h.readings, p.FieldEncoding, p.FieldIsHypothesis(), func(v Interpretation, _ *ragel.FieldGrams) { f(i, v) })
	}
}

func (h *httpStructures) observeInner(p *InnerProjection) {
	a := &h.innerStats
	a.Observed++
	if v := p.Tracks[p.Primary]; v.Regions > 0 {
		a.WithRegions++
		if v.Matched > 0 {
			a.Matched++
		}
	}
	if p.Limited() {
		a.Limited++
	}
	for j, x := range p.Vector {
		h.inner[j] = max(h.inner[j], x)
	}
}

func (h *httpStructures) retain(slot, index int, name bool) {
	if h.replay.active {
		h.keepFacts(slot, index, name)
	}
	pool := &h.values
	if name {
		pool = &h.names
	}
	// Restore the slot pointer from the previous request when possible.
	// projectTracks clears the entire projection before filling it. Swapping
	// ownership on eviction avoids copying both the vector and the evidence.
	if slot == len(*pool) {
		if slot < cap(*pool) {
			*pool = (*pool)[:slot+1]
		} else {
			*pool = append(*pool, nil)
		}
	}
	if h.index == index {
		(*pool)[slot], h.current = h.current, (*pool)[slot]
	} else if p := (*pool)[slot]; p != nil && p.Tracks[StructureRaw].Present {
		*p = StructureProjection{}
	}
}

func (h *httpStructures) finish(values, names []ragel.RegionRank) {
	h.stats.Scalar = h.stats.Admitted - h.stats.Deferred - h.stats.BudgetSkipped - h.stats.Observed
	for _, r := range values {
		h.countRetained(h.values[r.Slot])
	}
	for _, r := range names {
		h.countRetained(h.names[r.Slot])
	}
}

func (h *httpStructures) countRetained(p *StructureProjection) {
	if p != nil && p.Tracks[StructureRaw].Present {
		h.stats.Retained++
		if p.Inner.Retained != 0 {
			h.innerStats.Retained++
		}
	}
}
