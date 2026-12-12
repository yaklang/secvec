//go:build minirehs_regions

package secvec

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPContextFlags explains evidence beyond the trained request model.
// A profile deviation on its own is a reason to review, never a verdict.
type HTTPContextFlags uint16

const (
	HTTPEncodedNUL HTTPContextFlags = 1 << iota
	HTTPEncodedPath
	HTTPUnusualEncoding
	HTTPProxyReport
	HTTPUnknownRoute
	HTTPUnknownField
	HTTPUnexpectedType
	HTTPUnexpectedLength
	HTTPUnexpectedSymbols
)

// HTTPInspection retains the unmodified model prediction. Alert and Review
// are mutually exclusive. A caller that discards Review loses coverage.
type HTTPInspection struct {
	HTTPMultiResult
	Signals       HTTPContextFlags
	Alert, Review bool
}

// InspectInto adds context checks to AnalyzeInto during the same payload pass.
// Pass nil for a site-independent inspection. Use one trusted baseline per
// virtual service. No inference call updates the profile.
func (m *HTTPMultiModel) InspectInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPInspection, error) {
	if w == nil {
		return HTTPInspection{}, errors.New("secvec: HTTP region workspace required")
	}
	c := &w.context
	c.active = true
	c.profile = profile
	defer c.reset()
	result, err := m.AnalyzeInto(raw, cfg, w)
	if err != nil {
		return HTTPInspection{}, err
	}
	alert, review := c.disposition(result.Prediction.IsAttack, result.Incomplete)
	return HTTPInspection{HTTPMultiResult: result, Signals: c.flags, Alert: alert, Review: review}, nil
}

func (c *httpContextState) disposition(alert, incomplete bool) (bool, bool) {
	if c.flags&(HTTPEncodedNUL|HTTPEncodedPath) != 0 {
		alert = true
	} else if alert && !incomplete && c.flags == 0 && c.telemetry.complete() {
		// Never turn an ambiguous proxy report into an unconditional pass.
		c.flags |= HTTPProxyReport
		alert = false
	}
	return alert, !alert && (c.flags != 0 || incomplete)
}

type httpContextState struct {
	active, form bool
	flags        HTTPContextFlags
	profile      *HTTPProfile
	route        *httpRouteProfile
	builder      *HTTPProfileBuilder
	telemetry    proxyEvidence
}

func (c *httpContextState) reset() { *c = httpContextState{} }

func (c *httpContextState) begin(fd *FlowDissection, b *httpParamBatch) {
	if c.builder != nil {
		c.builder.endpoint = fd.EndpointTemplate
		return
	}
	if c.profile != nil && len(c.profile.routes) > 0 {
		c.route = c.profile.routes[fd.EndpointTemplate]
		if c.route == nil {
			c.flags |= HTTPUnknownRoute
		}
	}
	media, _, _ := strings.Cut(fd.ContentType, ";")
	media = strings.TrimSpace(media)
	c.form = media == "application/x-www-form-urlencoded"
	if fd.Method == "POST" && len(b.slots) > 0 && !b.stats.Incomplete && b.stats.InputBytes <= 16<<10 {
		c.telemetry.active = media == "application/json" && b.regions.block[Dim2xHTTPWAFBypassHdr-88] == 0
	}
}

// Use the decoder's final statistics while the Ragel lane is live. Legacy
// single-byte text is common. Do not alert on a UTF-8 error alone.
func (c *httpContextState) field(f httpParamRef, meta *httpFieldMeta, v *PVec2x, rank float32, st *ragel.StreamStats) {
	if c.builder != nil || c.route != nil {
		if f.loc == LocQuery || f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON) {
			c.shape(f, meta, v, st)
		}
	}
	if c.builder != nil {
		return
	}
	if c.telemetry.active {
		c.telemetry.field(f, meta, v, rank)
	}
	if st == nil || !st.HasDecoded || meta.truncated || (f.loc != LocQuery && f.loc != LocPath && !(f.loc == LocBody && c.form && meta.container == httpForm)) {
		return
	}
	mask := st.NormByteMask
	if st.NullBytes > 0 || mask[0]&1 != 0 {
		c.flags |= HTTPEncodedNUL
	}
	// Count malformed sequences only in heavily escaped textual values with
	// component separators. Keep isolated encoding anomalies for review.
	malformed := !st.NormValidUTF8 && st.NormHighBytes >= 4 && st.URLEncBytes >= 12
	if malformed || st.EvasionUnicodeHits >= 2 {
		separator := mask[0]&(1<<'/') != 0 || mask[1]&(1<<('\\'-64)) != 0
		compact := st.NormSpaces == 0 && mask[0]&((1<<'.')|(1<<'%')) != 0
		if separator || compact {
			c.flags |= HTTPEncodedPath
		} else {
			c.flags |= HTTPUnusualEncoding
		}
	}
}

// Narrow evidence for browser network reports. The JSON parser supplies
// the parent and object offset for each leaf, including out-of-order lanes.
// Require a matching proxy and timing fields in every entry. A conflicting
// field anywhere in N vetoes demotion, even when it was outside the top K.
type proxyEvidence struct {
	active, reporter bool
	proxy            netip.AddrPort
	n                int
	entries          [16]struct {
		scope int
		keys  uint16
	}
}

const (
	reportServer uint16 = 1 << iota
	reportProxy
	reportURL
	reportAge
	reportElapsed
	reportNetwork
	reportProtocol
	reportStatus
	reportRate
	reportCode
	reportQUIC
	reportRequired = reportServer | reportProxy | reportURL | reportAge | reportElapsed | reportNetwork | reportProtocol | reportStatus | reportRate
)

var reportRoot = jsonParent(0, nil, '{')
var reportEntries = jsonParent(jsonParent(reportRoot, []byte("entries"), '['), nil, '{')

func (p *proxyEvidence) field(f httpParamRef, m *httpFieldMeta, v *PVec2x, rank float32) {
	if f.loc != LocBody {
		if f.loc != LocHeader || m.risk > 0 || rank >= .05 {
			p.active = false
		}
		return
	}
	if m.container != httpJSON || m.broken || m.conflict || m.truncated {
		p.active = false
		return
	}
	if m.depth == 1 && m.parent == reportRoot && f.name == "reporter" && f.value == "chrome" && !p.reporter {
		p.reporter = true
		return
	}
	if m.depth != 3 || m.parent != reportEntries || (f.name != "server_ip" && (rank >= .05 || m.risk > 0 || v[Dim2xMultiPrimConfirm] > 0)) {
		p.active = false
		return
	}
	var bit uint16
	switch f.name {
	case "server_ip":
		if len(f.value) > 48 || v[DimPrimSSRFNetScheme] == 0 {
			p.active = false
			return
		}
		addr, err := netip.ParseAddrPort(f.value)
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" || (p.proxy.IsValid() && p.proxy != addr) {
			p.active = false
			return
		}
		p.proxy = addr
		bit = reportServer
	case "was_proxied":
		if f.value == "true" {
			bit = reportProxy
		}
	case "url":
		if len(f.value) > 8 && strings.HasPrefix(f.value, "https://") {
			bit = reportURL
		}
	case "request_age_ms":
		bit = reportAge
	case "request_elapsed_ms":
		bit = reportElapsed
	case "network_changed":
		if f.value == "false" || f.value == "true" {
			bit = reportNetwork
		}
	case "protocol":
		bit = reportProtocol
	case "status":
		bit = reportStatus
	case "sample_rate":
		bit = reportRate
	case "http_response_code":
		bit = reportCode
	case "quic_broken":
		bit = reportQUIC
	}
	if bit&(reportAge|reportElapsed|reportCode) != 0 && (len(f.value) > 20 || v[DimNumericPurity] != 1) {
		bit = 0
	}
	if bit == 0 || f.value == "" {
		p.active = false
		return
	}
	i := 0
	for i < p.n && p.entries[i].scope != m.scope {
		i++
	}
	if i == p.n {
		if i == len(p.entries) {
			p.active = false
			return
		}
		p.entries[i].scope = m.scope
		p.n++
	}
	e := &p.entries[i]
	if e.keys&bit != 0 {
		p.active = false
	}
	e.keys |= bit
}

func (p *proxyEvidence) complete() bool {
	if !p.active || !p.reporter || p.n == 0 {
		return false
	}
	for i := 0; i < p.n; i++ {
		if p.entries[i].keys&reportRequired != reportRequired {
			return false
		}
	}
	return true
}
