package cookieplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The boundary that fired the prefix has already been consumed. The
// counter covers only the host, not the option, scheme, port or path.
// Each label is 1..63 raw bytes with alphanumeric edges.
const (
	fragmentLabel     = `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?`
	fragmentHost      = fragmentLabel + `(?:\.` + fragmentLabel + `)+`
	fragmentOctet     = `(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])`
	fragmentCount     = FragmentTrim + `(?:-[cn](?:` + fragmentGap + `)?[0-9]{1,3}` + fragmentGap + `)?`
	fragmentItem      = `[^ \t|&;,]`
	fragmentItems     = "(?:" + fragmentItem + "+,)*"
	fragmentReference = fragmentItems + `(?i:https?:)?//`
)

// Start the host counters with an alphanumeric byte. In particular,
// a flag with a leading dash cannot supply letters or width to a name.
func Endpoint() ragel.CookieFragmentSuffix {
	return ragel.CookieFragmentSuffix{
		After: Ping,
		Plan: ragel.CookieFragmentPlan{
			First: HostComplete, Prefixes: 1 << (HostLetter - HostComplete),
			Forms: fieldplan.CompileWireForms(
				fragmentCount+fragmentHost+FragmentTrim,
				fragmentCount+`(?:[A-Za-z0-9][A-Za-z0-9.-]*)?[A-Za-z]`,
				fragmentCount+fragmentOctet+`(?:\.`+fragmentOctet+`){3}`+FragmentTrim,
				fragmentCount+`[A-Za-z0-9][A-Za-z0-9.-]*`,
			),
		},
		Count: 1 << 3, MaxBytes: 253,
	}
}

func Reference() ragel.CookieFragmentSuffix {
	return ragel.CookieFragmentSuffix{
		After: Transfer,
		Plan: ragel.CookieFragmentPlan{
			First: ReferenceComplete,
			Forms: fieldplan.CompileWireForms(
				fragmentReference+fragmentHost+`(?::[0-9]{1,5})?(?:[/?#]`+fragmentItem+`*)?\}`,
				fragmentReference+`[A-Za-z0-9.-]+`,
				fragmentItems,
			),
		},
		Count: 1 << 1, Reset: 1 << 2, MaxBytes: 253,
		// High bytes are legal only in opaque items and the opaque suffix.
		// Tilde has exactly that membership, including inside malformed names.
		Opaque: '~',
	}
}
