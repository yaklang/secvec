package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Bind a high-risk input format to a conversion tool. A filename,
// a remote image embedded in prose, or an offline conversion is inert.
func remoteVectorConversion(w [][]byte) bool {
	if len(w) == 4 && (string(w[0]) == "-delay" || string(w[0]) == "-quality") && len(w[1]) <= 4 && fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitDecimal) {
		w = w[2:]
	}
	return len(w) == 2 && remoteFile(w[0], ".mvg", ".msl") &&
		(fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitNativeName | fieldplan.UnitFile)) && fileType(w[1], ".png", ".jpg", ".jpeg", ".webp", ".gif")
}
