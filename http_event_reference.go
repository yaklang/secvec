//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A page reference may accompany a recorded event. It is never a proof
// by itself. Require a separate member that repeats the exact key and
// value of the event. These states only run inside a compact JSON string
// after an HTTP scheme. Gaps, escapes and further objects are forbidden.
const (
	eventScheme = eventDone + 1 + iota
	eventSlash
	eventAuthority
	eventHost
	eventHostEnd
	eventSuffix
	eventDomainEnd
	eventSegment
	eventSegmentPart
	eventPathEnd
	eventQueryName
	eventQueryAssign
	eventQueryValue
	eventQueryEnd
	eventFragment
	eventFragmentEnd
)

// One register holds the one-based ordinal of the reference and the
// low bit continues to mark list items. Neither can supply an event.
const eventInList = 1

func referenceStep(t ragel.SyntaxToken, phase uint64, c byte) uint64 {
	next := uint64(labelInvalid)
	switch phase {
	case eventSlash, eventAuthority:
		if c == '/' {
			next = phase + 1
		}
	case eventHost, eventSuffix:
		if t.ASCIIIdentifier() && t.End()-t.Start() <= 63 {
			next = eventHostEnd
			if phase == eventSuffix && t.ASCIIWord() && t.End()-t.Start() >= 2 &&
				!t.EqualFold("internal") && !t.EqualFold("local") && !t.EqualFold("localhost") &&
				!t.EqualFold("home") && !t.EqualFold("lan") && !t.EqualFold("onion") {
				next = eventDomainEnd
			}
		}
	case eventHostEnd, eventDomainEnd:
		switch c {
		case '-':
			next = eventHost
		case '.':
			next = eventSuffix
		case '/':
			if phase == eventDomainEnd {
				next = eventSegment
			}
		}
	case eventSegment, eventSegmentPart, eventPathEnd:
		switch {
		case phase != eventPathEnd && t.ASCIIIdentifier():
			next = eventPathEnd
		case phase == eventPathEnd && (c == '-' || c == '.'):
			next = eventSegmentPart
		case phase == eventPathEnd && c == '/':
			next = eventSegment
		case phase != eventSegmentPart && c == '?':
			next = eventQueryName
		case phase != eventSegmentPart && c == '#':
			next = eventFragment
		case phase != eventSegmentPart && c == '"':
			next = eventMore
		}
	case eventQueryName:
		if t.ASCIIName() && t.End()-t.Start() <= 32 {
			next = eventQueryAssign
		}
	case eventQueryAssign:
		if c == '=' {
			next = eventQueryValue
		}
	case eventQueryValue, eventFragment:
		if t.ASCIIIdentifier() {
			next = phase + 1
		}
	case eventQueryEnd, eventFragmentEnd:
		switch {
		case c == '"':
			next = eventMore
		case c == '-' || c == '.':
			next = phase - 1
		case phase == eventQueryEnd && c == '&':
			next = eventQueryName
		case phase == eventQueryEnd && c == '#':
			next = eventFragment
		}
	}
	return next
}
