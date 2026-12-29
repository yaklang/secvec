package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var (
	formNames        = compileFieldNames(fieldplan.CommonNameWords(), " \t/%=<>'\"\x60\x24{}();|\\")
	jsonNames        = compileFieldNames(nil, "<>'\"\x60\x24{}();|\\")
	metadataNames    = compileFieldNames(fieldplan.CommonNameWords(), "")
	formFields       = compileFormFields(false)
	screenFormFields = compileFormFields(true)
)

func compileFieldNames(words []string, special string) *ragel.NamePlan {
	p, err := ragel.CompileNamePlan(ragel.NameSpec{Contains: words, Exact: fieldplan.CommonReserved(), Special: special})
	if err != nil {
		panic(err)
	}
	return p
}

func compileFormFields(screen bool) *ragel.FormPlan {
	spec := ragel.FormSpec{Names: formNames, Root: '/'}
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
	if len(raw) >= 256 {
		cur.UseBatchBuf(&pb.formBatchBuf)
	}
	plan.ReadInto(raw, &cur)
	var field ragel.FormPair
	var keyIndex ragel.FormIndex
	var path *ragel.FormIndex
	if track {
		path = &keyIndex
	}
	count := 0
	for cur.Next(&field, path) {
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
				// An exact projection keyword is a name in APIs that accept
				// column lists. Keep both regions and do not mix the name into
				// the value. Compound or escaped keys retain the joint view.
				projection = field.Name.Contains && len(value) > 0 && pb.regions != nil && pb.regions.screen &&
					formNames.WholeFirst(field.Name, columnProjectionWord, eq)
				if projection || !field.Name.Contains && !field.Name.Exact {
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
		if over && !pb.reserveOverflow(loc, len(k)+len(value), embed) {
			continue
		}
		name := "_raw"
		if hasValue {
			name = reqSliceString(reqBase, reqStr, k)
		}
		if plus {
			dst := pb.allocScratch(len(embed))
			if changed, ok := cur.Copy(dst, field.End-len(embed), field.End); ok {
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
			pb.current.formPlus = false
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
			pb.current.component = httpValueOnly
			if projection || pb.regions != nil && pb.regions.screen && hasValue && len(embed) == len(value) && httpNameShape(field.Name.Shape).identifier(len(k)) {
				pb.addIdentifier(loc, name)
			}
		}
	}
	if track {
		pb.regions.indexReplacement = indexes.selectedReplacement()
	}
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
func reqSliceString(base []byte, baseStr string, sub []byte) string {
	if len(sub) == 0 {
		return ""
	}
	if len(baseStr) == len(base) {
		off := cap(base) - cap(sub)
		if off >= 0 && off+len(sub) <= len(base) && &base[off] == &sub[0] {
			return baseStr[off : off+len(sub)]
		}
	}
	return string(sub)
}
