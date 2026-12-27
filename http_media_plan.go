package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

func (m httpMedia) has(bits httpMedia) bool { return m&bits != 0 }
func (m httpMedia) rpc() rpcFormat {
	if !m.has(ctApplication) {
		return 0
	}
	if m.has(ctProto) {
		return rpcProto
	}
	if !m.has(ctStream) {
		return 0
	}
	v := rpcFramed
	if m.has(ctTextStream) {
		v |= rpcText
	}
	if m.has(ctConnect) {
		v |= rpcConnect
	}
	switch {
	case m.has(ctStreamProto):
		return v | rpcProto
	case m.has(ctStreamJSON):
		return v | rpcJSON
	default:
		return v | rpcUnknown
	}
}
func (m httpMedia) json() (bool, jsonFormat) {
	if m.has(ctLines) {
		return true, jsonLines
	}
	return m.has(ctJSON), jsonSingle
}

// Used only when a caller already owns the media string without a
// corresponding wire occurrence (e.g. an isolated response body).
func declaredMedia(ct string) httpMedia {
	var f ragel.MediaFacts
	httpMediaPlan.ReadInto([]byte(ct), nil, &f)
	return mediaClasses(&f, ct)
}

func mediaClasses(f *ragel.MediaFacts, ct string) httpMedia {
	m := httpMedia(f.Classes)
	if f.NonASCII || f.Tags&2 != 0 {
		// The legacy public API trims Unicode space on JSON and ASCII
		// horizontal space on forms. Retain this distinction for imports.
		media, _, _ := strings.Cut(ct, ";")
		m &^= ctForm | ctJSON | ctPlainJSON | ctLines | ctMarkdown
		if strings.TrimSpace(media) == "text/markdown" {
			m |= ctMarkdown
		}
		if f.NonASCII && m.has(ctApplication) {
			m &^= ctProto | ctStream | ctTextStream | ctConnect | ctStreamProto | ctStreamJSON
			r := rpcMedia(ct)
			if r == rpcProto {
				m |= ctProto
			}
			if r&rpcFramed != 0 {
				m |= ctStream
				if r&rpcConnect != 0 {
					m |= ctConnect
				}
				if r&rpcText != 0 {
					m |= ctTextStream
				}
				if r&rpcProto != 0 {
					m |= ctStreamProto
				}
				if r&rpcJSON != 0 {
					m |= ctStreamJSON
				}
			}
		}
		if strings.Trim(media, " \t") == "application/x-www-form-urlencoded" {
			m |= ctForm
		}
		if yes, mode := jsonMedia(ct); yes {
			if mode == jsonLines {
				m |= ctLines
			} else {
				m |= ctJSON
			}
			if plainJSONMedia(ct) {
				m |= ctPlainJSON
			}
		}
	}
	return m
}

var normalizedMultipart = declaredMedia("multipart/form-data")

// The wire occurrence, including parameters and casing, is still
// retained by the caller. Only the resulting string may be interned.
func (b *httpParamBatch) projectMedia(raw []byte) (string, httpMedia, bool) {
	// Only callers with a stand-alone media value enter here.
	control := ragel.HTTPControl{Kind: ragel.HTTPMedia}
	low := control.Folded[:]
	if len(raw) > len(low) {
		low = nil
	}
	httpMediaPlan.ReadInto(raw, low, &control.Media)
	if low == nil {
		// Stand-alone values do not have a captured header prefix.
		return b.finishLongMedia(raw, &control, false)
	}
	return b.consumeMedia(raw, &control)
}

func (b *httpParamBatch) consumeMedia(raw []byte, control *ragel.HTTPControl) (string, httpMedia, bool) {
	if len(raw) > len(control.Folded) {
		return b.finishLongMedia(raw, control, true)
	}
	f := &control.Media
	ct := f.Canonical
	if ct == "" && len(raw) > 0 {
		low := control.Folded[:len(raw)]
		if b != nil {
			ct = b.headerName(low)
		} else {
			ct = string(low)
		}
	}
	return ct, mediaClasses(f, ct), f.Tags&1 != 0
}

func (b *httpParamBatch) finishLongMedia(raw []byte, control *ragel.HTTPControl, hasPrefix bool) (string, httpMedia, bool) {
	f := &control.Media
	var ct string
	if f.NonASCII {
		// Unicode mapping can change both spelling and length. This is
		// a distinct legacy view, never another parse of the raw bytes.
		ct = strings.ToLower(string(raw))
		var mapped ragel.MediaFacts
		httpMediaPlan.ReadInto([]byte(ct), nil, &mapped)
		return ct, mediaClasses(&mapped, ct), mapped.Tags&1 != 0
	}
	if !f.Upper {
		if b != nil {
			ct = b.fieldString(raw)
		} else {
			ct = string(raw)
		}
	} else if !hasPrefix {
		ct = strings.ToLower(string(raw))
	} else {
		var low []byte
		if b != nil && b.regions != nil {
			low = b.allocScratch(len(raw))
		} else {
			low = make([]byte, len(raw))
		}
		control.CopyMedia(low, raw)
		if b != nil {
			ct = b.fieldString(low)
		} else {
			ct = string(low)
		}
	}
	return ct, mediaClasses(f, ct), f.Tags&1 != 0
}

func (m httpMedia) isRPC(screen bool) bool {
	if screen {
		return m.rpc() != 0
	}
	return m.has(ctRawRPC)
}
