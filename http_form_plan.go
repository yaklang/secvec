package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var (
	formFields       = compileFormFields(false)
	screenFormFields = compileFormFields(true)
)

func compileFormFields(screen bool) *ragel.FormPlan {
	spec := ragel.FormSpec{Names: vecplan.FormNames(), Root: '/'}
	for c, f := range segmentByte {
		spec.ValueFlags[c] = uint16(f)
	}
	if screen {
		spec.Objects = fieldplan.ObjectAssignments()
		spec.MaxDepth = morpheme.MaxExprStackDepth
		spec.MaxPartBytes = morpheme.MaxVerifySpanBytes
	}
	p, err := ragel.CompileFormPlan(spec)
	if err != nil {
		panic(err)
	}
	p = p.WithKeySpelling(vecplan.NameSpelling())
	if !screen {
		p, err = p.WithValueForms(fieldplan.FormCount, vecplan.CountValueForms())
		if err != nil {
			panic(err)
		}
	}
	return p
}

const columnProjectionWord = 2 // select

// Each collection owns one cursor and one ordering ledger. Projected
// values never borrow quotes, separators or state from a neighbour.

func extractPairs(raw, reqBase []byte, reqStr string, loc ParamLocation, pb *httpParamBatch, limit int, textQuery bool, record *assignmentRecord) int {
	if loc == LocCookie {
		cnt, _ := extractCookiePairs(raw, reqBase, reqStr, pb, limit)
		return cnt
	}
	var indexes indexedParams
	track := pb.regions != nil && pb.regions.screen && pb.regions.indexReplacement == 0
	plan := formFields
	if pb.regions != nil && pb.regions.screen {
		plan = screenFormFields
		if record != nil {
			plan = screenAssignmentFields
		}
	}
	var cur ragel.FormCursor
	plan.ReadInto(raw, &cur)
	var components ragel.FormComponents
	if loc == LocQuery {
		if pb.regions != nil {
			components = plans.RankedQuery()
		} else {
			components = plans.Query()
		}
	} else if pb.regions != nil {
		components = plans.RankedFormData()
	} else {
		components = plans.FormData()
	}
	base, mapped := requestOffset(reqBase, raw)
	if ragel.WorkEnabled && !mapped && pb.regions != nil && pb.regions.work != nil {
		pb.regions.work.add("unmapped-container", loc, len(raw))
	}
	projection := &pb.formProjection
	if err := cur.Project(components, base, projection, nil); err != nil {
		pb.stats.mark(HTTPFieldDecodeLimit)
		return 0
	}
	if pb.regions != nil && pb.regions.valueDetails != nil {
		if err := pb.regions.valueDetails.subscribeForm(projection); err != nil {
			pb.stats.mark(HTTPFieldDecodeLimit)
			return 0
		}
	}
	if k := pb.keyPlan; k != nil {
		if err := projection.SubscribeLastComponentKeys(vecplan.LexicalKeyPlan(), len(raw), k.sequenceFor(len(raw))); err != nil {
			pb.stats.mark(HTTPFieldDecodeLimit)
			pb.pool.unavailable = true
			return 0
		}
	}
	if pb.regions == nil {
		if err := pb.pool.bind(&cur, loc, limit, pb.views != nil && pb.views.source == modelParameter); err != nil {
			pb.pool.unavailable = true
			pb.stats.mark(HTTPFieldDecodeLimit)
			return 0
		}
	}
	var field ragel.FormPair
	var keyIndex ragel.FormIndex
	var path *ragel.FormIndex
	if track {
		path = &keyIndex
	}
	count := 0
	for cur.Next(&field, path) {
		key, val := projection.Fields()
		pb.stats.ParameterText.Add(key)
		pb.stats.ParameterText.Add(val)

		if record != nil && plan == screenAssignmentFields {
			record.observeWire(&field, &cur, len(raw))
		}
		details := cur.Details()
		pair := raw[field.Start:field.End]
		eq := field.Equal - field.Start
		hasValue, plus := field.Equal >= 0, field.Plus
		rooted := field.Rooted
		var observed segmentFlags
		if field.Observed {
			observed = segmentInspected | segmentFlags(field.ValueFlags)
		}
		bindingFlags := observed
		if rooted {
			observed |= segmentByte['/']
		}
		if !hasValue || plus || field.End+1 == len(raw) {
			track = false
			path = nil
		}
		if len(pair) == 0 {
			continue
		}
		count++
		var k []byte
		var projection bool
		value, embed := pair, pair
		if hasValue {
			k, value = pair[:eq], pair[eq+1:]
			if eq >= 22 && len(pair)%4 == 0 &&
				details.PaddingOnly && field.RawBase64Alphabet {
				hasValue, k, value, embed = false, nil, pair, pair
				// The whole spelling is the operand, not just the suffix
				// after '='. A value-only proof cannot cover this view.
				observed = 0
				track = false
				path = nil
			} else {
				// The exposed parameter and the aggregate may consume
				// different facts from the same assignment.
				projection = field.Name.Contains && len(value) > 0 && pb.regions != nil && pb.regions.screen &&
					vecplan.FormNames().WholeFirst(field.Name, columnProjectionWord, eq)
				if pb.regions == nil && !details.KeyPlus || projection || !field.Name.Contains && !field.Name.Exact {
					embed = value
					// Only raw pluses inside the chosen view require a
					// materialized form value. Framing used the whole pair.
					plus = details.ValuePlus
				}
			}
		}
		over := count > limit
		if pb.regions != nil {
			// Don't allocate a normalized copy of a rejected form value.
			if plus && pb.skipRegion(loc, len(embed)) {
				continue
			}
			over = false
		}
		joint := pb.regions == nil && hasValue && len(embed) == len(value) && (field.Name.Contains || field.Name.Exact)
		if over {
			// Budget the spelling ranked by the transaction. For a joint
			// operand either component can justify retaining the candidate.
			width := len(k) + len(value)
			keep := vecplan.KeepOverflow(&val.Raw)
			if joint || len(embed) == len(pair) {
				width = len(pair)
				keep = keep || vecplan.KeepOverflow(&key.Raw)
			}
			if !pb.reserveCandidate(loc, width, keep) {
				continue
			}
		}
		var modelAssignment int
		if joint {
			idx := len(pb.slots)
			if over {
				idx = len(pb.overflow)
			}
			if !pb.pool.record(idx, over, base+field.Start, base+field.End) {
				pb.pool.unavailable = true
				if pb.views != nil && pb.views.source != valueParameter {
					modelAssignment = -1
				}
				pb.stats.mark(HTTPFieldDecodeLimit)
			} else if pb.views != nil && pb.views.source != valueParameter {
				modelAssignment = len(pb.pool.rows)
			}
		}
		name := "_raw"
		if hasValue {
			name = reqSliceString(reqBase, reqStr, k)
		}
		if hasValue && field.Spelling.Present {
			x := field.Spelling
			pb.current.keyFacts = committedKey(len(k), x.Classes, x.Forms, x.Hash)
		}
		modelOnly := modelAssignment != 0 && pb.views.source == modelParameter
		var operand ragel.FlowOutput
		var bound bool
		if !modelOnly && pb.regions == nil && !over && hasValue && len(value) > 0 && len(value) == len(embed) {
			operand, bound = pb.pool.operand.Output()
		}
		if modelOnly {
			pb.current.formPlus = field.Plus
		} else if bound {
			pb.current.formPlus = plus
		} else if plus {
			dst := pb.allocScratch(len(embed))
			if loc == LocBody && pb.regions != nil && pb.regions.fold.original != nil {
				pb.current.sourcePatch = new(ragel.SpellingPatch)
			}
			if changed, ok := cur.CopyWithEdits(dst, field.End-len(embed), field.End, pb.current.sourcePatch); ok {
				pb.current.formPlus = changed
				embed = dst
			} else {
				pb.stats.mark(HTTPFieldDecodeLimit)
				observed = 0
			}
		}
		v := reqSliceString(reqBase, reqStr, value)
		if over {
			pb.addOverflow(loc, name, v, embed)
			if modelAssignment != 0 {
				pb.pool.useAssignment(&pb.overflow[len(pb.overflow)-1].meta, modelAssignment, len(pair))
			}
			pb.formKeys(key, val, &field, base, hasValue, true)
			pb.current.formPlus = false
			pb.current.sourcePatch = nil
		} else {
			if hasValue && len(embed) > len(value) {
				pb.current.component = httpPair
			}
			pb.current.eventCandidate = field.AssignmentDepth == 1
			pb.current.boundEvent = field.AssignmentDepth == 2
			if len(embed) == len(value) {
				pb.current.observed = observed
			}
			ordinal := len(pb.slots)
			pb.addBytes(loc, name, v, embed)
			pb.formKeys(key, val, &field, base, hasValue, false)
			if modelOnly {
				pb.rawSlices[ordinal] = nil
			} else if bound {
				if plus && pb.views != nil {
					pb.views.fields[ordinal].sameRawValue = false
				}
				pb.commitOperand(ordinal, base+field.Equal+1, base+field.End, operand)
			} else if hasValue && len(value) == len(embed) {
				pb.saveField(ordinal, base+field.Equal+1, val)
			}
			if modelAssignment != 0 {
				pb.pool.useAssignment(&pb.views.fields[ordinal], modelAssignment, len(pair))
			}
			if track {
				binding := name
				// Only a query in a whole declared text body owns an
				// introducer. Preserve the framed name for all other uses.
				if field.Start == 0 && textQuery && details.Introduced {
					binding = binding[1:]
				}
				track = indexes.record(&keyIndex, field.Name, binding, pb, ordinal, bindingFlags, rooted)
				if !track {
					path = nil
				}
			}
			pb.current.observed = 0
			pb.current.eventCandidate = false
			pb.current.boundEvent = false
			pb.current.formPlus = false
			pb.current.sourcePatch = nil
			pb.current.component = httpValueOnly
			if projection || pb.regions != nil && pb.regions.screen && hasValue && len(embed) == len(value) && httpNameShape(field.Name.Shape).identifier(len(k)) {
				pb.addIdentifier(loc, name)
			}
		}
		if pb.regions == nil && hasValue && field.Spelling.Present {
			pb.commitHints(vecplan.AssignmentEvidence(field.Spelling.Forms, details.ValueForms, len(value)), over)
		}
		pb.current.keyFacts = httpKeyFacts{}

	}
	if track {
		pb.regions.indexReplacement = indexes.selectedReplacement()
	}
	pb.stats.ParameterText.Charge(projection.Stats())
	return count
}

// The field budget has already been applied to these slots. There can
// be no more distinct bindings than admitted slots. Keep query and form
// spelling separate from normalized or joined argument views.
func findCrossLocationQueryFormConflict(pb *httpParamBatch) int {
	if pb.formBindings == nil {
		pb.formBindings = new(ragel.FieldBindings)
	}
	queries := pb.formBindings
	queries.Reset(len(pb.slots))
	defer queries.Reset(0)
	at, status := queries.FirstDifference(len(pb.slots), func(i int) (string, string, ragel.BindingRole) {
		field := &pb.slots[i]
		key := field.name
		if len(field.value) == 0 || len(key) == 0 || len(key) > maxPairIdentifier || key[0] == '_' {
			return "", "", ragel.SkipBinding
		}
		switch field.loc {
		case LocQuery:
			return key, field.value, ragel.PublishBinding
		case LocBody:
			if pairKeyForms.Classify([]byte(key)) == pairIdentifier {
				return key, field.value, ragel.CompareBinding
			}
		}
		return "", "", ragel.SkipBinding
	})
	if status != 0 {
		pb.stats.mark(HTTPFieldLimit)
	}
	return at + 1
}

// reqSliceString returns a zero-alloc substring of baseStr when sub is backed by base
// (enabled only when len(base) <= 4096 so large bodies are never pinned in memory).
// A transformed entity without a wire alias owns a local coordinate space.
func requestOffset(base, sub []byte) (int, bool) {
	off := cap(base) - cap(sub)
	if off >= 0 && len(sub) > 0 && off <= len(base)-len(sub) && &base[off] == &sub[0] {
		return off, true
	}
	return 0, false
}

func reqSliceString(base []byte, baseStr string, sub []byte) string {
	if len(sub) == 0 {
		return ""
	}
	if len(baseStr) == len(base) {
		if off, ok := requestOffset(base, sub); ok {
			return baseStr[off : off+len(sub)]
		}
	}
	return string(sub)
}
