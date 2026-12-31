//go:build minirehs_regions

package secvec

import (
	"cmp"
	"errors"
	"math"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPSemanticValueOptions enables read-only observation of retained values.
// It includes independent value views of eligible name=value fields. Reserve
// is the maximum number of additional values from outside the request Top-K.
// Zero keeps only primary slots. The reserve has no vote in either model.
// Retention grows with the number of eligible fields, up to Reserve.
// Competing terminal readings come first, then changed readings, plain
// values and raw-only diagnostics. Length up to 4096, native field score
// and source order break ties. This order does not indicate severity.
type HTTPSemanticValueOptions struct {
	Reserve int
	// KeepRawCookies retains a complete raw Cookie value even if its
	// optional percent hypothesis failed. See HTTPSemanticValue.ErrorAt.
	KeepRawCookies bool
	// Visit runs synchronously after scoring, in primary and then reserve
	// order. Values and their readings are borrowed for the call only.
	// Do not modify them, reenter the workspace or retain their pointers.
	// A non-nil error stops visits and is returned with the computed result.
	// Vectors and sketches can contain sensitive data.
	Visit func(HTTPSemanticValue) error
}

// HTTPSemanticValue describes one observation, not an alert or a vote.
// Index is the original field index. Exactly one of Rank (primary) and
// ReserveRank (additional) is positive, both one-based. A positive Offset
// locates the value inside a pair, before field decoding. Wire describes
// the value itself. An empty span means no contiguous wire mapping.
// Only Rank > 0 with Offset == 0 and ErrorAt < 0 is scored by the request
// model. Check request coverage and the primary ranking independently.
type HTTPSemanticValue struct {
	Index, Rank, ReserveRank int
	Location                 ParamLocation
	Container                string
	Wire                     HTTPFieldSpan
	Offset                   int
	Declared                 ragel.FieldEncoding
	Hypothesis               bool
	// ErrorAt is -1 except for raw-only observations. A nonnegative
	// value is the failed percent hypothesis offset in the raw value.
	ErrorAt int
	// Modes includes raw, declared and eligible alternatives, or just
	// raw on a failed hypothesis. Shared modes alias raw. Terminal never
	// includes raw, even when raw is the only reading.
	Modes, Shared, Terminal ragel.FieldSet
	Readings                [len(PayloadInterpretations{})]HTTPSemanticReading
}

// HTTPSemanticReading is borrowed. A nil Vector means absent. Bytes
// counts the bytes in this reading, after any field decoding.
type HTTPSemanticReading struct {
	Vector         *InterpretationVector
	Grams          *ragel.FieldGrams
	Bytes, Changes uint32
	Languages      ragel.SyntaxLanguage
}

// SetValueObserver enables the complete value vectors and sketches on
// subsequent HTTP semantic calls. This also enables the full occupancy
// grid for models that normally omit it. No value is scanned again.
// A zero configuration disables the observer. Invalid options leave
// the previous configuration unchanged.
func (w *HTTPSemanticWorkspace) SetValueObserver(o HTTPSemanticValueOptions) error {
	if w == nil || o.Reserve < 0 || o.Visit == nil && (o.Reserve != 0 || o.KeepRawCookies) {
		return errors.New("secvec: invalid HTTP semantic value observer")
	}
	if (w.state.values != nil) != (o.Visit != nil) {
		w.teacher = nil
	}
	if o.Visit == nil {
		w.state.values = nil
	} else {
		if w.state.values == nil {
			w.state.values = new(httpObservedValues)
		}
		w.state.values.options = o
	}
	return nil
}

type httpValueParts = [len(payloadReadings{})]*httpSemanticPart

type httpValueKey struct {
	index, offset, errorAt  int
	location                ParamLocation
	declared                ragel.FieldEncoding
	modes, shared, terminal ragel.FieldSet
	priority                uint32
	order                   int
}

type httpValueHold struct {
	key   httpValueKey
	parts httpValueParts
}

type httpObservedValues struct {
	options HTTPSemanticValueOptions
	primary []httpValueKey
	reserve []*httpValueHold
	top     ragel.RegionTopK
}

func (o *httpObservedValues) reset() {
	o.primary = o.primary[:0]
	o.reserve = o.reserve[:0]
	// Reserve was validated on the way in. A zero limit never calls place.
	_ = o.top.Reset(ragel.RegionSelection{MaxK: o.options.Reserve})
}

// The heap grows with admitted fields, not the configured limit. Favor
// competing terminal readings, then other changed readings, then plain
// values. Raw-only diagnostics always come last. The bounded length
// breaks ties within a tier. The original nonnegative field score and
// source position break the remaining ties.
func (o *httpObservedValues) place(k httpValueKey) *httpValueParts {
	if o.options.Reserve == 0 {
		return nil
	}
	slot, ok := o.top.OfferWithPriority(k.index, float32(k.order), k.priority)
	if !ok {
		return nil
	}
	if slot == len(o.reserve) {
		o.reserve = slices.Grow(o.reserve, 1)[:slot+1]
		if o.reserve[slot] == nil {
			o.reserve[slot] = new(httpValueHold)
		}
	}
	h := o.reserve[slot]
	h.key = k
	return &h.parts
}

func (o *httpObservedValues) keep(w *HTTPRegionWorkspace, slot, index int, score float32) {
	if slot < 0 && o.options.Reserve == 0 {
		return
	}
	a := &w.views.fields[index]
	if a.broken || a.conflict || a.overflow || a.truncated || a.unfolded || a.noTrack || a.privateSyntax || a.identifier || a.fastScalar {
		return
	}
	f := w.frame.batch.slots[index]
	k := httpValueKey{index: index, errorAt: -1, location: f.loc, priority: math.Float32bits(score)}
	var parts *httpValueParts
	if slot >= 0 {
		dst := w.semantic.slots[slot]
		if dst.available {
			k.declared, k.modes, k.shared, k.terminal = dst.declared, dst.mask(), dst.shared, dst.terminal
			k.setOrder(dst.parts[0].bytes, dst.part(dst.declared).changes != 0)
			o.primary[slot] = k
			return
		}
		if dst.scalar {
			return
		}
		parts = &dst.parts
	}
	var v payloadReadings
	switch a.component {
	case httpPair:
		r := &w.semantic.suffix
		if !r.Present(ragel.FieldIdentity) {
			return
		}
		k.offset, k.declared = int(r.Offset()), ragel.FieldPercent
		w.structure.buffers.inputs().load(&v, r)
	case httpValueOnly:
		if slot >= 0 && (!o.options.KeepRawCookies || f.loc != LocCookie) {
			return
		}
		syntax, declared := semanticFieldSyntax(w, index, true)
		if !syntax.present {
			return
		}
		k.declared = declared
		w.structure.buffers.inputs().load(&v, &w.semantic.readings)
	default:
		return
	}
	state := v.inspect()
	candidates, terminal := state.alternatives()
	k.terminal = terminal
	k.modes = 1 | 1<<k.declared | candidates
	for j, z := range state {
		if k.modes&(1<<j) == 0 {
			continue
		}
		if !z.complete || v[j].Grams == nil {
			dec := v[j].Mapping
			if !o.options.KeepRawCookies || f.loc != LocCookie || j != int(ragel.FieldPercent) || k.declared != ragel.FieldPercent ||
				a.argument != 0 || a.filename || a.literal || dec == nil || dec.ErrorAt < 0 || dec.MapLimited {
				return
			}
			k.errorAt = dec.ErrorAt
			k.modes, k.shared, k.terminal = 1, 0, 0
			break
		}
		if j != 0 && v[j].Summary == v[0].Summary && !z.changed {
			k.shared |= 1 << j
		}
	}
	k.setOrder(v[0].Profile.Bytes, state[k.declared].changed)
	if slot >= 0 {
		// Only otherwise unused slots can carry a suffix or raw diagnostic.
		o.primary[slot] = k
	} else {
		parts = o.place(k)
		if parts == nil {
			return
		}
	}
	captureHTTPParts(parts, &v, k.modes&^k.shared, projectAll)
}

func (k *httpValueKey) setOrder(n uint32, changed bool) {
	tier := 1
	switch {
	case k.errorAt >= 0:
		tier = 0
	case k.terminal&^(1<<k.declared) != 0:
		tier = 3
	case k.terminal != 0 || changed:
		tier = 2
	}
	k.order = tier*4097 + min(int(n), 4096)
}

func (o *httpObservedValues) visit(w *HTTPRegionWorkspace, raw []byte) error {
	if o == nil {
		return nil
	}
	for i, t := range w.top.Finish() {
		k := &o.primary[t.Slot]
		if k.modes != 0 {
			if err := o.emit(w, raw, k, &w.semantic.slots[t.Slot].parts, i+1, 0); err != nil {
				return err
			}
		}
	}
	slices.SortFunc(o.reserve, func(a, b *httpValueHold) int {
		if a.key.order != b.key.order {
			return cmp.Compare(b.key.order, a.key.order)
		}
		if a.key.priority != b.key.priority {
			return cmp.Compare(b.key.priority, a.key.priority)
		}
		return cmp.Compare(a.key.index, b.key.index)
	})
	for i, h := range o.reserve {
		if err := o.emit(w, raw, &h.key, &h.parts, 0, i+1); err != nil {
			return err
		}
	}
	return nil
}

func (o *httpObservedValues) emit(w *HTTPRegionWorkspace, raw []byte, k *httpValueKey, parts *httpValueParts, rank, reserve int) error {
	span := w.resultSpans[k.index]
	if k.offset > 0 {
		if span.Start < 0 || span.End > len(raw) || span.End-span.Start != k.offset+int(parts[0].bytes) || raw[span.Start+k.offset-1] != '=' {
			span = HTTPFieldSpan{}
		} else {
			span.Start += k.offset
		}
	}
	v := HTTPSemanticValue{Index: k.index, Rank: rank, ReserveRank: reserve, Location: k.location, Offset: k.offset,
		Container: traceContainer(k.location, w.views.fields[k.index].container), Wire: span,
		Declared: k.declared, Hypothesis: k.location == LocCookie && k.declared != ragel.FieldIdentity,
		ErrorAt: k.errorAt, Modes: k.modes, Shared: k.shared, Terminal: k.terminal}
	for i, p := range parts {
		if k.modes&(1<<i) == 0 {
			continue
		}
		if k.shared&(1<<i) != 0 {
			p = parts[0]
		}
		v.Readings[i] = HTTPSemanticReading{Vector: &p.x, Grams: &p.grams, Bytes: p.bytes, Changes: p.changes, Languages: p.language}
	}
	return o.options.Visit(v)
}

// Acquire the logical slot before writing its new structure. If the
// evicted occurrence wins a reserve slot, exchange storage as well as
// the identity. A missing successor must leave no reading behind.
func (o *httpObservedValues) acquire(s *httpSemanticState, slot int) {
	if slot >= len(o.primary) {
		for len(o.primary) <= slot {
			o.primary = append(o.primary, httpValueKey{})
		}
		return
	}
	prior := o.primary[slot]
	o.primary[slot] = httpValueKey{}
	if prior.modes == 0 {
		return
	}
	if reserved := o.place(prior); reserved != nil {
		parts := &s.slots[slot].parts
		*reserved, *parts = *parts, *reserved
	}
}
