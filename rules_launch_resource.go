package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Require an explicit configuration stream, a staged output, and an
// independent remote input. A lower-case option or a configuration
// filename on disk has a different meaning.
func streamConfiguration(w [][]byte) bool {
	for len(w) > 5 {
		flag := w[0]
		if len(flag) < 2 || flag[0] != '-' {
			return false
		}
		for _, c := range flag[1:] {
			switch c {
			case 's', 'S', 'f', 'L':
			default:
				return false
			}
		}
		w = w[1:]
	}
	if len(w) == 3 && (string(w[0]) == "-K" || string(w[0]) == "--config") {
		return fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitStage) && unbrokenTransfer(w[2]) && browserAuthority(w[2])
	}
	if len(w) != 5 || string(w[0]) != "-K" && string(w[0]) != "--config" {
		return false
	}
	switch string(w[1]) {
	case "-", "/dev/stdin", "/dev/fd/0":
		return (string(w[2]) == "-o" || string(w[2]) == "--output") && fieldplan.TokenUnit(w[3]).HasAny(fieldplan.UnitStage) && remoteFile(w[4])
	}
	return false
}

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
