//go:build minirehs_regions

package telemetry

import (
	"context"
	"errors"
	"math/bits"
	"time"

	sv "github.com/yaklang/secvec"
)

// Media is a coarse class supplied by the integration. Never record a
// Content-Type string, boundary, extension or charset as a group label.
type Media uint8

const (
	Unknown Media = iota
	NoBody
	Form
	JSON
	XML
	Multipart
	RPC
	Text
	Binary
)

func action(v sv.HTTPAction) uint8 {
	switch v {
	case sv.HTTPAllow:
		return 1
	case sv.HTTPObserve:
		return 2
	case sv.HTTPReview:
		return 3
	case sv.HTTPWouldBlock:
		return 4
	}
	return 0
}

func family(v string) uint8 {
	switch v {
	case sv.ClassSQLi:
		return 1
	case sv.ClassCMDi:
		return 2
	case sv.ClassXSS:
		return 3
	case sv.ClassXXE:
		return 4
	case sv.ClassCodeWebShell:
		return 5
	case sv.ClassPathTraversal:
		return 6
	case sv.ClassReconScanner:
		return 7
	case sv.ClassSSTI:
		return 8
	case sv.ClassPromptInjection:
		return 9
	case sv.ClassDeserialization:
		return 10
	case sv.ClassSSRF:
		return 11
	case sv.ClassAuthTamper:
		return 12
	case sv.ClassCRLF:
		return 13
	case sv.ClassJNDI:
		return 14
	case sv.ClassOpenRedirect:
		return 15
	case sv.ClassNoSQLiLDAPi:
		return 16
	case sv.ClassJSONParser:
		return 17
	case sv.ClassFileUpload:
		return 18
	case sv.ClassHPP:
		return 19
	case sv.ClassHTTPSmuggling:
		return 20
	case sv.ClassDLPSecretPII:
		return 21
	}
	return 0
}

func location(v sv.ParamLocation) uint8 {
	switch v {
	case sv.LocPath:
		return 1
	case sv.LocQuery:
		return 2
	case sv.LocHeader:
		return 3
	case sv.LocCookie:
		return 4
	case sv.LocBody:
		return 5
	}
	return 0
}

func decile(v float64) uint8 {
	if !(v >= 0 && v <= 1) {
		return 0
	}
	return 1 + min(uint8(v*10), 9)
}

func failure(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, sv.ErrHTTPWorkerBusy):
		return 1
	case errors.Is(err, sv.ErrHTTPWorkerClosed):
		return 2
	case errors.Is(err, sv.ErrHTTPRequestLimit):
		return 3
	case errors.Is(err, context.DeadlineExceeded):
		return 4
	case errors.Is(err, context.Canceled):
		return 5
	case errors.Is(err, sv.ErrHTTPWorkerConfig):
		return 6
	}
	return 7
}

// Record consumes the outputs of one ShadowInto call before the workspace
// is reused. Supply the length fed to the detector and a negative latency
// for an unmeasured call. A nil advice records detection alone, never an
// implied allow. The error is counted without rendering its message.
// False reports inconsistent instrumentation. That observation is still
// counted as an incomplete error and must not be retried.
func (w *Window) Record(n int, media Media, elapsed time.Duration, d sv.HTTPDetection, s *sv.HTTPShadowDecision, err error) bool {
	var review sv.HTTPReviewReason
	if err == nil && d.Review {
		review = d.ReviewReasons()
	}
	return w.record(n, media, elapsed, &d, s, err, len(d.Regions.Fields), review)
}

// RecordObservation accepts the detached output of HTTPWorker.Inspect.
// Record admission failures too. No failed call is an implied pass.
func (w *Window) RecordObservation(n int, media Media, elapsed time.Duration, o sv.HTTPObservation, err error) bool {
	var d sv.HTTPDetection
	d.Alert, d.Review, d.PolicyViolation = o.Alert, o.Review, o.PolicyViolation
	d.Regions.Stats = o.Stats
	if !o.Ran && err == nil {
		o.Advice.Action = "" // missing error for a request that never ran
	}
	return w.record(n, media, elapsed, &d, &o.Advice, err, o.Kept, o.ReviewReasons)
}

func (w *Window) record(n int, media Media, elapsed time.Duration, d *sv.HTTPDetection, s *sv.HTTPShadowDecision, err error, kept int, review sv.HTTPReviewReason) bool {
	if w == nil || w.index == nil {
		return false
	}
	z := &w.totals
	h := &z.Hist
	k := signature{Media: uint8(media)}
	invalid := n < 0 || media > Binary || d.Alert && d.Review || kept < 0 || d.Regions.Stats.InputFields < 0
	if media > Binary {
		k.Media = 0
	}
	st := &d.Regions.Stats
	incomplete := d.Incomplete || st.Incomplete || err != nil || d.Regions.SelectionCapped
	protocol, policy, unknown := st.ProtocolAnomaly(), d.PolicyViolation != 0, false
	k.Issues = uint32(d.Regions.CoverageIssues())
	k.Review = uint16(review)
	var score, risk, support uint8
	if s != nil {
		k.Action = action(s.Action)
		k.Status = uint16(s.Status)
		k.Issues |= uint32(s.Issues)
		k.Reasons = uint32(s.Reasons)
		incomplete = incomplete || s.Status&sv.HTTPStatusIncomplete != 0 || k.Issues != 0
		protocol = protocol || s.Status&sv.HTTPStatusProtocolError != 0
		policy = policy || s.Status&sv.HTTPStatusPolicyViolation != 0
		unknown = s.Status&sv.HTTPStatusUnknownContext != 0
		k.Behavior, k.Basis, k.Family = uint8(s.Behavior), uint8(s.Basis), family(s.Family)
		k.Location = location(s.Location)
		invalid = invalid || k.Action == 0 || s.Role > sv.HTTPRoleMetadata || s.Behavior > sv.MaxHTTPBehavior() || s.Basis > sv.HTTPBasisScopedDirective ||
			s.Location != "" && k.Location == 0 || s.Family != "" && k.Family == 0
		if k.Location != 0 {
			k.Role = uint8(s.Role)
			k.Depth = 1 + min(s.Layers, 3)
			if s.Rank > 0 {
				risk = decile(float64(s.FieldRisk))
				invalid = invalid || risk == 0
			}
		}
		if s.Scored {
			score = decile(s.RequestScore)
			invalid = invalid || score == 0
		}
		if s.ValueTested {
			support = 1
			if s.RequestHigh {
				support++
			}
			if s.ValueHigh {
				support++
			}
		}
		switch s.Action {
		case sv.HTTPAllow:
			invalid = invalid || d.Alert || d.Review || incomplete || s.Status != 0 || k.Issues != 0 || policy || protocol
		case sv.HTTPWouldBlock:
			invalid = invalid || !d.Alert || !s.WouldBlock() || incomplete || k.Issues != 0 || policy || protocol || support != 3 || s.Basis == 0 || s.Behavior == 0 || k.Location == 0 || s.Rank <= 0 || k.Review != 0
		case sv.HTTPObserve:
			invalid = invalid || d.Review || incomplete
		case sv.HTTPReview:
			invalid = invalid || !d.Review && !incomplete
		}
	} else {
		k.Location = location(d.Attribution.Location)
		k.Behavior = uint8(d.Evidence.Kind)
		invalid = invalid || k.Behavior > uint8(sv.MaxHTTPBehavior())
	}
	incomplete = incomplete || k.Issues != 0
	// Keep the schema closed even if a newer detector supplies flags
	// the receiver has not learned yet.
	invalid = invalid || k.Status >= 1<<8 || k.Issues >= 1<<21 || k.Reasons >= 1<<19 || k.Review >= 1<<12
	if invalid {
		z.Invalid++
		h.Failure[8]++
		incomplete, unknown = true, true
		k = signature{}
		score, risk, support = 0, 0, 0
	} else {
		h.Failure[failure(err)]++
	}
	switch {
	case err != nil || invalid:
		k.Decision = 4
	case d.Alert:
		k.Decision = 1
	case d.Review:
		k.Decision = 2
	case incomplete:
		k.Decision = 3
	}
	z.Count++
	if incomplete {
		z.Incomplete++
	}
	if unknown {
		z.Unknown++
	}
	if policy {
		z.Policy++
	}
	if protocol {
		z.Protocol++
	}
	var lt int
	if elapsed >= 0 {
		lt = 1 + min(bits.Len64(uint64(elapsed)), 32)
	}
	h.Bytes[bin(n)]++
	h.Fields[bin(st.InputFields)]++
	h.Kept[bin(kept)]++
	h.Latency[lt]++
	h.Score[score]++
	h.Risk[risk]++
	h.Support[support]++
	h.Media[k.Media]++
	h.Depth[k.Depth]++
	h.Action[k.Action]++
	h.Decision[k.Decision]++
	if k.Decision != 0 || k.Action >= 2 || incomplete || protocol || policy || unknown {
		z.Intervention++
		w.count(k)
	}
	return !invalid
}
