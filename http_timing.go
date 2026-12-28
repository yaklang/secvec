//go:build minirehs_regions

package secvec

import (
	"bytes"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A browser report may copy a round-trip timing cookie into JSON with
// HTML-quoted delimiters. Verify the single entity-count cue while both
// scanner tracks belong to this field. The original cookie, the URL and
// every other field still go through their normal decisions.
func timingCookie(f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x, originHash uint64) bool {
	rawWidth := out.Width()
	if originHash == 0 || f.loc != LocBody || m.container != httpJSON || m.depth != 2 || f.name != "cp.RT" ||
		m.component != httpValueOnly || m.literal || m.filename || m.identifier || m.truncated || m.overflow ||
		m.noTrack || m.broken || m.conflict || m.residual || m.invalidEscapes != 0 ||
		st.BytesTotal != rawWidth || st.BytesTotal != len(f.value) || st.BytesTotal > 512 ||
		!st.HasDecoded || !st.ValidUTF8 || !st.NormValidUTF8 ||
		st.B64Len != 0 || st.QueryPlusDecoded || st.Ctrls != 0 || st.NullBytes != 0 || st.EvasionUnicodeHits != 0 ||
		st.CommentHits != 0 || st.HexUniEsc != 0 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 ||
		st.HighBytes != 0 || st.Backslashes != 0 || st.Freq['%'] != 0 || st.NestedLayers != 1 ||
		st.HTMLEntCount != int(st.Freq['&']) || st.HTMLEntCount < 8 || st.HTMLEntCount > 12 ||
		st.BytesTotal-st.NormLen != 4*st.HTMLEntCount+2 || acts.AnyFlag(e.flags.oastCanaryHost) ||
		!singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) {
		return false
	}
	var empty [ragel.DirtyChainWords]uint64
	if acts.ChainWords(ragel.TrackRaw) != empty || acts.ChainWords(ragel.TrackDecoded) != empty {
		return false
	}
	return out.EvalKVSchema(httpBoomerangKVPlan, originHash)
}

// The two quotes account for six bytes each on the wire. Each remaining
// entity has to supply exactly one ampersand between complete pairs.
// Accept one version, a DNS page domain matching both browser headers,
// a session UUID, counters and a root-only beacon address. No nested
// parameters, credentials, ports, IP literals or executable text.
func timingRecord(b []byte, raw string, origin []byte) bool {
	const (
		version uint16 = 1 << iota
		domain
		session
		beacon
		firstCounter
		// ss, sl and tt are required. Later counters are optional.
		required = version | domain | session | beacon | firstCounter | firstCounter<<1 | firstCounter<<2
	)
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' ||
		!strings.HasPrefix(raw, "&quot;") || !strings.HasSuffix(raw, "&quot;") {
		return false
	}
	b = b[1 : len(b)-1]
	wire := len("&quot;")
	var seen uint16
	for {
		pair, rest, more := bytes.Cut(b, []byte("&"))
		k, value, ok := bytes.Cut(pair, []byte("="))
		if !ok || len(value) == 0 {
			return false
		}
		var bit uint16
		switch string(k) {
		case "z":
			if string(value) != "1" || seen != 0 {
				return false
			}
			bit = version
		case "dm":
			if !bytes.Equal(value, origin) || !simpleDNSName(value) {
				return false
			}
			bit = domain
		case "si":
			if !isUUIDSegBytes(value) {
				return false
			}
			bit = session
		case "bcn":
			if len(value) < 7 || value[0] != '/' || value[1] != '/' || value[len(value)-1] != '/' ||
				!simpleDNSName(value[2:len(value)-1]) {
				return false
			}
			bit = beacon
		default:
			for i, key := range [...]string{"ss", "sl", "tt", "obo", "ld", "nu", "cl"} {
				if string(k) == key {
					bit = firstCounter << i
					break
				}
			}
			if bit == 0 || len(value) > 13 {
				return false
			}
			for _, c := range value {
				if !jsonDigit(c) && (c < 'a' || c > 'z') {
					return false
				}
			}
		}
		if seen&bit != 0 {
			return false
		}
		seen |= bit
		wire += len(pair)
		if !more {
			return wire == len(raw)-len("&quot;") && seen&required == required
		}
		if wire > len(raw) || !strings.HasPrefix(raw[wire:], "&amp;") {
			return false
		}
		wire += len("&amp;")
		b = rest
	}
}

func timingRecordDomain(b []byte, raw []byte) ([]byte, bool) {
	const (
		version uint16 = 1 << iota
		domain
		session
		beacon
		firstCounter
		required = version | domain | session | beacon | firstCounter | firstCounter<<1 | firstCounter<<2
	)
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' ||
		len(raw) < 12 || string(raw[:6]) != "&quot;" || string(raw[len(raw)-6:]) != "&quot;" {
		return nil, false
	}
	b = b[1 : len(b)-1]
	wire := len("&quot;")
	var seen uint16
	var dm []byte
	for {
		pair, rest, more := bytes.Cut(b, []byte("&"))
		k, value, ok := bytes.Cut(pair, []byte("="))
		if !ok || len(value) == 0 {
			return nil, false
		}
		var bit uint16
		switch string(k) {
		case "z":
			if string(value) != "1" || seen != 0 {
				return nil, false
			}
			bit = version
		case "dm":
			if !simpleDNSName(value) {
				return nil, false
			}
			dm = value
			bit = domain
		case "si":
			if !isUUIDSegBytes(value) {
				return nil, false
			}
			bit = session
		case "bcn":
			if len(value) < 7 || value[0] != '/' || value[1] != '/' || value[len(value)-1] != '/' ||
				!simpleDNSName(value[2:len(value)-1]) {
				return nil, false
			}
			bit = beacon
		default:
			for i, key := range [...]string{"ss", "sl", "tt", "obo", "ld", "nu", "cl"} {
				if string(k) == key {
					bit = firstCounter << i
					break
				}
			}
			if bit == 0 || len(value) > 13 {
				return nil, false
			}
			for _, c := range value {
				if !jsonDigit(c) && (c < 'a' || c > 'z') {
					return nil, false
				}
			}
		}
		if seen&bit != 0 {
			return nil, false
		}
		seen |= bit
		wire += len(pair)
		if !more {
			if wire == len(raw)-len("&quot;") && seen&required == required {
				return dm, true
			}
			return nil, false
		}
		if wire+5 > len(raw) || string(raw[wire:wire+5]) != "&amp;" {
			return nil, false
		}
		wire += len("&amp;")
		b = rest
	}
}

func fnv1a64Bytes(b []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for _, c := range b {
		h ^= uint64(c)
		h *= prime64
	}
	return h
}
