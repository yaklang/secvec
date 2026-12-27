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

func remoteDocumentConversion(w [][]byte) bool {
	if len(w) != 6 || !remoteFile(w[5], ".odt", ".ods", ".odp", ".doc", ".docx", ".docm", ".rtf", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx") {
		return false
	}
	var headless, convert, staging bool
	for i := 0; i < 5; i++ {
		switch string(w[i]) {
		case "--headless":
			headless = true
		case "--convert-to":
			i++
			switch string(w[i]) {
			case "pdf", "html", "txt":
				convert = true
			default:
				return false
			}
		case "--outdir":
			i++
			staging = string(w[i]) == "/tmp" || string(w[i]) == "/var/tmp" || string(w[i]) == "/dev/shm" || fieldplan.TokenUnit(w[i]).HasAny(fieldplan.UnitStage)
		default:
			return false
		}
	}
	return headless && convert && staging
}
