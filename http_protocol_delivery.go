package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Protocol delivery is independent of model admission. A round contains
// at most one occurrence of each physical role. Repetition starts a new
// round without replacing an earlier column or scanning a spelling again.
type protocolDelivery struct {
	screen                bool
	columns               [4]int
	calls, regions, bytes int
}

const (
	routeProtocol = iota
	agentProtocol
	sourceProtocol
	entityProtocol
)

func (p *protocolDelivery) add(lane, width int) {
	if width <= 0 {
		return
	}
	if p.columns[lane] != 0 {
		p.flush()
	}
	p.columns[lane] = width
}
func (p *protocolDelivery) flush() {
	any := false
	for _, width := range p.columns {
		if width > 0 {
			p.regions++
			p.bytes += width
			any = true
		}
	}
	if any {
		p.calls++
		p.columns = [4]int{}
	}
}
func (p *protocolDelivery) finish(e ragel.ExtentFacts, st *HTTPScanStats) {
	// Extent is the single committed logical envelope even with multiple
	// child values, compression, fragmented transfer or quoted separators.
	// Count only the declared prefix, never a logical-to-physical estimate.
	// During screening only the quoted key and longer body markers
	// consume a text column. Prefix-only and framing claims are produced
	// by the envelope itself. This never disables field or document actions.
	if e.Open && e.Closed && (!p.screen || e.Output >= len("\"query\"")) {
		p.add(entityProtocol, min(e.Output, plans.ProtocolBodyWindow))
	}
	p.flush()
	st.ProtocolCalls += p.calls
	st.ProtocolRegions += p.regions
	st.ProtocolBytes += p.bytes
	*p = protocolDelivery{}
}
func (o *ResponseObservation) count(st *HTTPScanStats) {
	if o.Observed == 0 {
		return
	}
	st.ProtocolCalls++
	st.ProtocolRegions++
	st.ProtocolBytes += o.Observed
}
