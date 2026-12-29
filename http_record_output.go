//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// The receiver cannot access the parent workspace, the request or a
// scratch lane. Only value results survive the output notification.
// The role and wire span belong to the submitted field, never to an
// equal value that happened to share this scan.
type cookieRecordOutput struct {
	step    fielddecision.FieldStep
	plan    *ragel.EffectPlan
	effects fielddecision.Effects
	index   int
	role    ragel.Role
	wire    HTTPFieldSpan
	ready   bool
	records [2]recordProjection
}

func (r *cookieRecordOutput) receive(out ragel.RegionOutput) {
	r.begin(out)
	r.projectRecords(out)
}

func (r *cookieRecordOutput) begin(out ragel.RegionOutput) {
	meta := out.Meta()
	*r = cookieRecordOutput{plan: r.plan, effects: fieldEffects(out.Effects(r.plan)), index: meta.Index, role: meta.Role, ready: true}
	if span, known := out.Facts().Range(ragel.TrackRaw, 0, meta.Width); known {
		r.wire = HTTPFieldSpan{Start: span.RawStart, End: span.RawEnd}
	}
}
func (r *cookieRecordOutput) projectRecords(out ragel.RegionOutput) {
	r.records[0] = committedRecord(out, ragel.TrackRaw)
	if out.Meta().DecodedLen != 0 {
		r.records[1] = committedRecord(out, ragel.TrackDecoded)
	}
}

const (
	cookieValueRole ragel.Role = iota + 16
	cookieNameRole
	cookiePairRole
	cookieFragmentRole
)

func cookieOutputRole(m *httpFieldMeta) ragel.Role {
	if m.identifier || m.component == httpNameOnly {
		return cookieNameRole
	}
	if m.component == httpPair {
		return cookiePairRole
	}
	if m.cookieFragment {
		return cookieFragmentRole
	}
	return cookieValueRole
}
