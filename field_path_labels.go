package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// Retain the directory roles used by request paths. A scalar can also
// carry a delimited leaf, without being a whole request target.
var artifactPath = func() *ragel.LabelPlan {
	p, err := ragel.CompilePathSchema(ragel.PathSchema{Segment: vecplan.SegmentSchema()})
	if err != nil {
		panic(err)
	}
	s := ragel.LabelSchema{Separator: '.', Classes: extensionForms}
	for i := range s.Alphabet {
		c := byte(i)
		if isASCIIAlphaByte(c) || jsonDigit(c) {
			s.Alphabet[c] = true
			s.Repetition[c] = c | 32
		}
	}
	s.Alphabet['_'], s.Alphabet['-'] = true, true
	labels, err := p.CompileLabels(s)
	if err != nil {
		panic(err)
	}
	return labels
}()

func hasUploadDirSegment(path []byte) bool {
	v := artifactPath.Read(path)
	return v.Path.Exports&(1<<(vecplan.PathUploadContext-1)) != 0
}

// Walk the bounded class vector, never the source. The earliest eligible
// inner label retains precedence even when several spellings overlap.
func chainedExtensionFamily(v *ragel.LabelFacts) string {
	if v.Status != 0 || v.Count < 3 {
		return ""
	}
	n := v.Count
	match := -1
	for i := n - 2; i >= 1; i-- {
		if v.Parts[i+1]&fieldplan.ExtTail == 0 {
			break
		}
		if v.Parts[i]&(fieldplan.ExtExec|fieldplan.ExtInner) != 0 {
			match = i
		}
	}
	if match >= 1 {
		if match == n-2 && v.Parts[match]&fieldplan.ExtExtendedPage != 0 && v.Terminal&fieldplan.ExtPage != 0 {
			return ClassCodeWebShell
		}
		return ClassFileUpload
	}
	if v.Parts[n-2]&fieldplan.ExtMedia != 0 && v.Terminal&fieldplan.ExtExec != 0 {
		return ClassFileUpload
	}
	return ""
}

// A short leaf with no terminal spelling cannot contribute evidence.
// Large leaves and multipart absolute paths have independent consumers.
func filenamePath(raw []byte, multipart bool, m *[4]uint64) scalarProof {
	path := raw
	scheme := (raw[0]|32) == 'h' && (sliceHasPrefixASCII(raw, "http://") || sliceHasPrefixASCII(raw, "https://"))
	if scheme {
		if !multipart && (m[0]&(1<<'?'|1<<'='|1<<'&'|1<<'#') != 0 || !hasTailPrimaryScriptExt(raw)) {
			return scalarProof{}
		}
		start := 7
		if raw[4]|32 == 's' {
			start++
		}
		slash := findByte(raw[start:], '/')
		if slash < 0 {
			return scalarProof{}
		}
		path = raw[start+slash:]
	} else if len(raw) >= 200 {
		// A long wire leaf may contain non-ASCII bytes. Its ASCII
		// punctuation is already known from the exact field mask.
		ascii := [4]uint64{m[0], m[1]}
		if !uploadPathAlphabet(&ascii) {
			return scalarProof{}
		}
	} else if !(multipart && len(raw) >= 6 && raw[0] == '/') {
		if !uploadPathAlphabet(m) {
			return scalarProof{}
		}
		hits, _ := extensionTails.Terminal(raw)
		if hits>>suffixDotted == 0 {
			return scalarProof{}
		}
	}
	f := artifactPath.Read(path)
	n := f.End - f.Leaf
	if n == 0 {
		return scalarProof{}
	}
	dot := f.Last > f.Leaf+1
	x := f.Terminal
	if !scheme && len(raw) >= 200 {
		if f.LongestRepeat >= 64 || f.SingleDirectories >= 25 || multipart && n >= 200 || dot && x&fieldplan.ExtExec != 0 {
			return scalarProof{ClassFileUpload, "oversized_upload_filename"}
		}
	}
	if !scheme && !uploadPathAlphabet(m) {
		return scalarProof{}
	}
	placed := f.Path.Exports&(1<<(vecplan.PathUploadContext-1)) != 0
	if scheme && (!dot || !multipart && (x&fieldplan.ExtPrimary == 0 || !placed) || !uploadPathAlphabet(&f.Path.Mask)) {
		return scalarProof{}
	}
	system := multipart && len(raw) >= 6 && raw[0] == '/'
	if path[f.Leaf] == '.' || !maskHas(m, '.') || !dot {
		x = 0
	}
	if x&fieldplan.ExtExec != 0 || x&fieldplan.ExtTail != 0 && (f.Count >= 3 || system) {
		if !scheme {
			if family := chainedExtensionFamily(&f); family != "" {
				return scalarProof{family, "double_extension_upload"}
			}
			if x&fieldplan.ExtExec != 0 && x&fieldplan.ExtAlternate != 0 {
				if x&fieldplan.ExtArchive != 0 {
					return scalarProof{ClassCodeWebShell, "phar_extension_upload"}
				}
				return scalarProof{ClassFileUpload, "alt_script_extension"}
			}
		}
		if x&fieldplan.ExtExec != 0 && x&fieldplan.ExtPrimary != 0 && placed {
			if x&fieldplan.ExtASP != 0 {
				return scalarProof{ClassCodeWebShell, "uploaded_script_path"}
			}
			return scalarProof{ClassFileUpload, "uploaded_script_path"}
		}
	}
	if system && (sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, "/root/.ssh/") || sliceHasPrefixASCII(raw, "/var/spool/cron/")) {
		return scalarProof{ClassPathTraversal, "multipart_absolute_system_path"}
	}
	if multipart && x&fieldplan.ExtExec != 0 && x&fieldplan.ExtPackage != 0 {
		return scalarProof{ClassFileUpload, "multipart_binary_executable"}
	}
	return scalarProof{}
}
