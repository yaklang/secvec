package secvec

import (
	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/vecplan"
)

type httpPathProjection struct {
	proxy          bool
	facts          ragel.PathFacts
	upload, normal scalarProof
}

func (p *httpPathProjection) protocol(dst *httpProtocolFlags, f *httpPathFlagIDs) {
	v := &p.facts
	set := func(id ragel.FlagID) { dst[id>>6] |= 1 << (id & 63) }
	if v.Last&(1<<vecplan.PathStatic) != 0 {
		set(f.staticExt)
	}
	if v.Seen&(1<<vecplan.PathAuth) != 0 {
		set(f.authLogin)
	}
	if v.Seen&(1<<vecplan.PathBulk) != 0 {
		set(f.bulkExport)
	}
	if v.Seen&(1<<vecplan.PathUpload) != 0 {
		set(f.upload)
	}
	if v.Seen&(1<<vecplan.PathRPC) != 0 {
		set(f.webhookRPC)
	}
	if v.Seen&(1<<vecplan.PathAdmin) != 0 {
		set(f.admin)
	}
	if v.Seen&(1<<vecplan.PathDebug) != 0 {
		set(f.debugProbe)
	}
	if v.Seen&(1<<vecplan.PathMetrics) != 0 {
		set(f.debugMetrics)
	}
	if v.Seen&(1<<vecplan.PathComment) != 0 {
		set(f.commentGap)
	}
	known := v.Counts[1]
	if v.WindowLast&(1<<vecplan.PathKnownEnd) != 0 {
		known++
	}
	if v.Counts[0] > known || v.WindowLast&(1<<vecplan.PathSensitiveSuffix|1<<vecplan.PathSensitiveComposite) != 0 ||
		v.WindowSeen&(1<<vecplan.PathSensitiveContains) != 0 {
		set(f.sensitive)
	}
}

// Each directory occurrence is classified once. Only the final filename
// proof needs to consume the projected byte set and upload context.
func (p *httpPathProjection) commit(v ragel.PathFacts, raw []byte, screen bool) {
	p.facts = v
	if !screen || len(raw) < 4 || len(raw) > 512 || raw[0] != '/' {
		return
	}
	if len(raw) >= 10 && v.Exports&(1<<(vecplan.PathUploadContext-1)) != 0 {
		if p.proxy {
			raw = raw[1:]
		}
		p.upload = uploadFilenameMasked(raw, false, &v.Mask)
	}
}
