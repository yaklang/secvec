package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The vocabulary, script ranges and evidence thresholds are policy.
// Label boundaries, port syntax and ACE decoding belong to the host plan.
const (
	domainInterior = 1 << iota
	domainPrefix
	domainACE
	domainServiceIO
	domainIO
	domainServiceME
	domainME
	domainPrivate
	domainMetadata
	domainGoog
)

const (
	latinLabel = iota
	greekOrCyrillicLabel
)

var destinationHost = func() *ragel.HostPlan {
	p, err := ragel.CompileHostPlan(ragel.HostSpec{
		Labels: []string{
			"(?i:com|net|org|edu|gov|example)",
			"(?i:example-.+)",
			"(?i:xn--..+)",
			"(?i:nip|sslip|xip)", "(?i:io)",
			"(?i:localtest|lvh|vcap)", "(?i:me)",
			"(?i:localhost|local|internal)", "(?i:metadata)", "(?i:goog)",
		},
		Decoded: []ragel.HostRuneRange{
			{Lo: 'a', Hi: 'z', Bit: latinLabel}, {Lo: 'A', Hi: 'Z', Bit: latinLabel},
			{Lo: 0xc0, Hi: 0x24f, Bit: latinLabel}, {Lo: 0x1e00, Hi: 0x1eff, Bit: latinLabel},
			{Lo: 0x370, Hi: 0x3ff, Bit: greekOrCyrillicLabel}, {Lo: 0x400, Hi: 0x52f, Bit: greekOrCyrillicLabel},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func qualifiedHost(h *ragel.HostFacts) bool {
	return h.Qualified && !h.Rooted && h.Colon < 0
}

func acceptsNavigationHost(auth []byte, h *ragel.HostFacts, allowTrailingDot bool) bool {
	if len(auth) < 3 {
		return false
	}
	if h.Bracketed {
		return h.Close >= 2 && parseTrustIPToken(auth, false, false).valid
	}
	if h.Colon >= 0 && (!h.DecimalPort || h.PaddedPort) || h.Rooted && (!allowTrailingDot || h.NameEnd < 4) || !h.Qualified {
		return false
	}
	if h.AlphaFinal && h.NameEnd-h.Last >= 2 || h.Final&domainACE != 0 {
		return true
	}
	return parseTrustIPToken(auth, false, false).valid
}

func interiorDomain(h *ragel.HostFacts) bool {
	return h.Labels >= 3 && h.Labels <= 12 && (h.Interior&domainPrefix != 0 || h.Deep&domainInterior != 0)
}

func mixedIDN(h *ragel.HostFacts) bool {
	return h.Decoded&(1<<greekOrCyrillicLabel) != 0 && (h.Labels >= 2 || h.Rooted || h.Decoded&(1<<latinLabel) != 0)
}

const (
	referenceWeb uint64 = 1 << iota
	referenceCommand
	referenceTransfer
	referenceService
	referenceSocket
	referenceFile
)

var destinationSyntax = func() *ragel.ReferencePlan {
	query, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "#intent;"},
		{Bit: 1, Text: "--"}, {Bit: 1, Text: "; "},
	})
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileReferencePlan(ragel.ReferenceSpec{
		Schemes: []string{
			"(?i:https?)",
			"(?i:dict|gopher)",
			"(?i:ftp|sftp|tftp|smb)",
			"(?i:ldaps?|rmi|netdoc|redis|mysql|postgresql|mongodb)",
			"(?i:unix|http\\+unix)",
			"(?i:file)",
		},
		Tolerant: referenceWeb, Host: destinationHost, Query: query, MaxSeparators: 12, MaxAuthority: 384,
		Separators: "／＼∕⁄⧸",
		Components: &ragel.ReferenceComponents{
			Schemes: referenceWeb,
			Terms: fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
				{Text: ".."}, {Text: ";."}, {Text: "models:/"}, {Text: "artifact_uri="},
			}),
			Extension: extensionForms,
			PercentBytes: [4]uint64{
				1<<' ' | 1<<',' | 1<<':' | 1<<';' | 1<<'/' | 1<<'?' | 1<<'=' | 1<<'&' | 1<<'+',
				1 << ('|' & 63),
			},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Independently apply the destination role to one spelling's facts. A
// recovered or truncated authority cannot validate a whole host.
func projectNavigation(b []byte, f *ragel.ReferenceFacts, use destinationUse, folded bool) (r navigationRef, ok bool) {
	if f.Status != 0 || f.Dirty || len(b)-f.Begin < 5 || len(b)-f.Start < 4 || !f.Relative && f.Scheme&referenceWeb == 0 {
		return r, false
	}
	n := f.Count
	r.leading, r.relative, r.slashes = f.Leading, f.Relative, n
	r.irregular = f.Gapped || f.Upper || f.Changed
	if f.Relative && n < 2 && !(n == 1 && r.irregular) {
		return r, false
	}
	auth := b[f.Start:f.End]
	r.tail = b[f.End:]
	if f.LeadingDot && len(auth) > 4 && f.At < 0 && acceptsNavigationHost(auth[1:], &f.Host, false) {
		r.irregular = true
		r.host = auth[1:]
		return r, true
	}
	if len(auth) < 3 || n == 0 && !r.irregular && !r.leading && use == incidentalDestination && len(r.tail) != 0 {
		return r, false
	}
	if n == 1 && r.relative {
		if len(r.tail) == 0 || r.tail[0] == '\\' && (len(r.tail) <= 1 || f.Tail.Backslash >= 0 || f.Tail.Dot >= 0) {
			return r, false
		}
	}
	r.irregular = r.irregular || n != 2 && (!r.relative || use != incidentalDestination || len(r.tail) > 1 || n >= 4 && len(r.tail) == 1)
	if f.At >= 0 {
		u := b[f.Start:f.At]
		simple := f.User.Simple && len(u) <= 64
		basicCred := use != fetchDestination && f.Host.Colon < 0 && f.User.Colon > 0 && simple
		r.userinfo = len(u) > 0 && (!f.LeadingDot && (qualifiedHost(&f.User) || acceptsNavigationHost(u, &f.User, false)) || (folded || basicCred) && simple)
		if !r.userinfo {
			return r, false
		}
		auth = b[f.At+1 : f.End]
	} else if f.LeadingDot {
		return r, false
	}
	if !acceptsNavigationHost(auth, &f.Host, folded) {
		return r, false
	}
	r.host = auth
	return r, true
}
