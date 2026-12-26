package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// The low four bits are wire occurrences, including parameters. Body
// consumers use the separately anchored essence and subtype classes.
// No media declaration alone authorizes skipping a field.
type httpMedia uint64

const (
	ctMultipart httpMedia = 1 << iota
	ctOctets
	ctBoundary
	ctDashBoundary
	ctMultipartBody
	ctMultipartExact
	ctMultipartParam
	ctMarkdown
	ctRawJSON
	ctRawXML
	ctRawHTML
	ctRawGraphQL
	ctRawDump
	ctRawForm
	ctRawRPC
	ctApplication
	ctJSON
	ctPlainJSON
	ctLines
	ctForm
	ctText
	ctPing
	ctImage
	ctBinary
	ctJSONExact
	ctProto
	ctStream
	ctTextStream
	ctConnect
	ctStreamProto
	ctStreamJSON
	ctFormPrefix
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

var httpMediaPlan = func() *ragel.MediaPlan {
	var s ragel.MediaSpec
	add := func(scope ragel.MediaScope, match ragel.WordMatch, flags httpMedia, words ...string) {
		for _, w := range words {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Text: w, Match: match, Scope: scope, Class: ragel.Class(flags), Intern: scope == ragel.MediaWhole && match == ragel.WordExact})
		}
	}
	const whole, essence, sub = ragel.MediaWhole, ragel.MediaEssence, ragel.MediaSubtype
	const contains, exact, prefix, suffix = ragel.WordContains, ragel.WordExact, ragel.WordPrefix, ragel.WordSuffix
	add(whole, contains, ctMultipart, "multipart/")
	add(whole, contains, ctOctets, "octet-stream")
	add(whole, contains, ctBoundary, "boundary=")
	add(whole, contains, ctDashBoundary, "boundary=--")
	add(whole, contains, ctMultipartBody, "multipart/form-data", "multipart/mixed", "multipart/related", "multipart/alternative")
	add(essence, exact, ctMarkdown, "text/markdown")
	add(whole, contains, ctRawJSON, "json")
	add(whole, contains, ctRawXML, "xml")
	add(whole, contains, ctRawHTML, "text/html")
	add(whole, contains, ctRawGraphQL, "application/graphql")
	add(whole, contains, ctRawDump, "text/csv", "application/sql")
	add(whole, contains, ctRawForm, "x-www-form-urlencoded")
	add(whole, contains, ctRawRPC, "grpc", "protobuf", "connect+proto")
	add(whole, prefix, ctApplication, "application/")
	add(whole, prefix, ctMultipartParam, "multipart/form-data;")
	add(whole, prefix, ctFormPrefix, "application/x-www-form-urlencoded")
	add(whole, prefix, ctText, "text/plain")
	add(whole, prefix, ctImage, "image/")
	add(whole, exact, ctMultipartExact, "multipart/form-data")
	add(whole, exact, ctBinary, "application/octet-stream")
	add(whole, exact, ctPing, "text/ping")
	add(whole, exact, ctJSONExact, "application/json")
	add(whole, exact, 0, "application/json; charset=utf-8", "application/json;charset=utf-8", "application/x-www-form-urlencoded", "text/html", "text/html; charset=utf-8", "text/plain", "text/plain; charset=utf-8")
	add(essence, exact, ctPlainJSON|ctJSON, "application/json", "text/json")
	add(essence, exact, ctJSON, "application/csp-report")
	add(essence, suffix, ctJSON, "+json")
	add(essence, exact, ctLines, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(essence, exact, ctForm, "application/x-www-form-urlencoded")
	add(sub, exact, ctProto, "proto", "protobuf", "x-protobuf", "vnd.google.protobuf")
	for _, v := range []struct {
		prefix string
		mode   httpMedia
	}{
		{"grpc", ctStream}, {"grpc-web", ctStream}, {"grpc-web-text", ctStream | ctTextStream}, {"connect", ctStream | ctConnect},
	} {
		if v.prefix != "connect" {
			add(sub, exact, v.mode|ctStreamProto, v.prefix)
		}
		add(sub, prefix, v.mode, v.prefix+"+")
		add(sub, exact, ctStreamProto, v.prefix+"+proto")
		add(sub, exact, ctStreamJSON, v.prefix+"+json")
	}
	for _, c := range []byte(headerValueBytes) {
		s.Tags[c] |= 1
	}
	for _, c := range []byte("\v\f\r\n") {
		s.Tags[c] |= 2
	}
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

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
