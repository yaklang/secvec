//go:build minirehs_regions

package secvec

import (
	"strconv"

	"github.com/yaklang/minirehs/ragel"
)

// DefaultHTTPScreenConfig increases the field count for structured bodies
// without increasing the total payload budget or the number of scored slots.
// ScreenInto honors smaller caller-specified limits too.
func DefaultHTTPScreenConfig() (HTTPMultiConfig, error) {
	cfg, err := DefaultHTTPMultiConfig()
	cfg.Limits.MaxRegions = 8192
	cfg.MaxDecodeBytes = defaultHTTPScreenDecodeBytes
	return cfg, err
}

// HTTPResolution records why an otherwise ambiguous request was passed.
// A zero value means no contextual exception was used.
type HTTPResolution uint16

const (
	HTTPResolvedProxy HTTPResolution = 1 << iota
	HTTPResolvedMetadataURL
	HTTPResolvedPreference
	HTTPResolvedTitle
	HTTPResolvedInertLink
	HTTPResolvedReportQuery
	HTTPResolvedMetadata
	HTTPResolvedTemplate
	HTTPResolvedBusinessDomain
)

var (
	unsafeURLBytes   = ragel.BuildByteSetMask("<>\\\x60\"'@{}|")
	unsafeQueryBytes = ragel.BuildByteSetMask("<>\\\x60\"'@{}")
	activeSyntax     = ragel.BuildByteSetMask("<>()\\\x60$\"{};=/")
	preferenceSyntax = ragel.BuildByteSetMask("<>()\\\x60$@/|")
	unsafeLinkBytes  = ragel.BuildByteSetMask("<>\\\x60$'{}|%")
)

const (
	networkID  uint64 = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
	titleHints        = operandHints
	timeHints         = timerHints
)

// Only the primitive and sub-primitive coordinates are independent cues.
// 40..63 and 76..83 are representation and aggregate features.
func singleFamily(v []float32, allowed uint64) bool {
	for _, interval := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := interval[0]; d < interval[1]; d++ {
			if v[d] >= minHTTPValueRisk && allowed&(1<<(d-24)) == 0 {
				return false
			}
		}
	}
	return true
}

// reportLiteral supplements the advisory checks. Check bounded literal
// fields while in the existing visit, never parse the JSON body a second time.
func reportLiteral(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if f.loc != LocBody {
		return true
	}
	switch f.name {
	case "request_age_ms", "request_elapsed_ms", "http_response_code", "sample_rate", "was_proxied", "network_changed", "quic_broken":
		if !m.literal {
			return false
		}
	default:
		if m.literal {
			return false
		}
	}
	switch f.name {
	case "sample_rate":
		if len(f.value) > 16 || len(f.value) == 0 || f.value[0] < '0' || f.value[0] > '1' {
			return false
		}
		rate, err := strconv.ParseFloat(f.value, 64)
		return err == nil && rate > 0 && rate <= 1
	case "protocol":
		return f.value == "HTTPS" || f.value == "HTTP" || f.value == "SPDY" || f.value == "QUIC" ||
			f.value == "H2" || f.value == "HTTP/2" || f.value == "HTTP/3" || f.value == ""
	case "status":
		return f.value == "ok" || f.value == "http.error" || f.value == "aborted" || proxyFailureStatus(f.value) != 0
	case "quic_broken":
		return f.value == "true" || f.value == "false"
	case "url":
		if st == nil || st.Ctrls != 0 || st.NullBytes != 0 || httpValueIntersects(st.RawByteMask, unsafeURLBytes) {
			return false
		}
		if !st.HasDecoded || st.NormByteMask[0]&0xffffffff == 0 && !httpValueIntersects(st.NormByteMask, unsafeURLBytes) {
			return true
		}
		return m.querySeparator && !httpValueIntersects(st.NormByteMask, unsafeQueryBytes) &&
			(simpleHTTPText(st) || versionListText(m, st))
	}
	return true
}

// Account for both passes independently. A second encoded field,
// residual escape, nested URL or other unaccounted edit cannot borrow
// the version list's exception.
func versionListText(m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.versionEscapes != 0 && st.NestedLayers == 2 && !m.residual &&
		st.URLEncBytes == 3*int(st.Freq['%']) && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3+int(m.versionEscapes)) &&
		st.ValidUTF8 && st.NormValidUTF8 && st.B64Len == 0 && !st.QueryPlusDecoded &&
		st.CommentHits == 0 && st.EvasionUnicodeHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		st.NormByteMask[0]&0xffffffff == 0 && st.NormByteMask[1]>>63 == 0
}

// Multiple comparisons on a large structured document produce many more
// incidental hits than a short scalar. Keep independent execution signals,
// combined traversal + file paths and hard protocol findings actionable.
// Ambiguous matches require review even when the scan budget ran out.
func (s *httpValueSlot) ambiguous() bool {
	if s.hardSubshell || s.arithProbe ||
		(s.activeTagSink && s.vector[DimValueBody] > 0 && s.vector[DimValueForm] == 0 && s.vector[DimValueJSON] == 0) {
		return false
	}
	v := &s.vector
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	if has(DimValueMixed) || has(DimPrimWebShellCode) || has(DimPrimPromptInj) || has(DimPrimXXEEntity) ||
		has(Dim2xSubSQLiUnionStack) || has(DimPrimTautology) || has(Dim2xSubXSSDOMSink) || has(Dim2xSubCMDiWinPS) ||
		has(Dim2xSubJNDILookup) || has(Dim2xSubCRLFHeaderSplit) || has(DimValueNewControls) || s.canary || s.obfuscated || v[Dim2xSubURLAuthorityRisk] >= .9 ||
		has(DimPrimPathTraversal) && has(DimPrimSensitivePath) || has(DimPrimSQLDML) && has(DimPrimSQLFunc) {
		return false
	}
	if has(DimValueNewOperators) && (has(DimValueNewQuotes) || has(DimValueNewBrackets)) {
		return false
	}
	return has(Dim2xSubOpenRedirect) || has(DimPrimXSSEventProto) || has(DimPrimXSSTagDOM) ||
		has(DimPrimPathTraversal) || has(DimPrimSensitivePath) || has(DimPrimNoSQLLDAP) ||
		has(Dim2xSubCMDiUnix) || has(Dim2xSubURLAuthorityRisk) && !has(DimValueNewPath)
}

// A context exception may inspect a directly URL-escaped scalar. The
// normalized text on its own is not sufficient: removal of a comment,
// nested escape or an inferred interpretation of '+' can change syntax.
func simpleHTTPText(st *ragel.StreamStats) bool {
	return cleanHTTPTextTracks(st) && (!st.HasDecoded || st.BytesTotal-st.NormLen == st.URLEncBytes/3*2)
}

// Complete textual tracks are a prerequisite. Each caller still has to
// account for the exact encoding transition of its own container.
func cleanHTTPTextTracks(st *ragel.StreamStats) bool {
	return st.ValidUTF8 && st.Ctrls == 0 && st.NullBytes == 0 && st.B64Len == 0 &&
		!st.QueryPlusDecoded && st.CommentHits == 0 && st.EvasionUnicodeHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		(!st.HasDecoded || st.NormLen > 0 && st.NormValidUTF8 && st.NestedLayers <= 1 &&
			st.NormByteMask[0]&0xffffffff == 0 && st.NormByteMask[1]>>63 == 0)
}

func singlePartialFamily(v []float32) bool {
	for _, interval := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := interval[0]; d < interval[1]; d++ {
			if v[d] >= .50 {
				return false
			}
		}
	}
	const (
		famSQL    = 1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) | 1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiUnionStack-24) | 1<<(Dim2xSubSQLiTimeError-24)
		famXSS    = 1<<(DimPrimXSSTagDOM-24) | 1<<(DimPrimXSSEventProto-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(Dim2xSubXSSDOMSink-24)
		famCmd    = 1<<(DimPrimCmdShellMeta-24) | 1<<(DimPrimCmdBinOS-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(Dim2xSubCMDiWinPS-24)
		famPath   = 1<<(DimPrimPathTraversal-24) | 1<<(DimPrimSensitivePath-24)
		famNet    = 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
		famDeser  = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24) | 1<<(Dim2xSubDeserPHPPy-24)
		famCode   = 1 << (DimPrimWebShellCode - 24)
		famPrompt = 1 << (DimPrimPromptInj - 24)
		famNoSQL  = 1 << (DimPrimNoSQLLDAP - 24)
		famPacker = 1 << (Dim2xEvasionPackerObfusc - 24)
	)
	for _, mask := range [...]uint64{famSQL, famXSS, famCmd, famPath, famNet, famDeser, famCode, famPrompt, famNoSQL, famPacker} {
		if singleFamily(v, mask) {
			return true
		}
	}
	return false
}
