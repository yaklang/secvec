//go:build minirehs_regions

package secvec_tests

import (
	"strings"

	"github.com/yaklang/secvec/internal/fieldplan"
)

// Independent spelling oracles. All fixtures use ASCII prefixes.
func referenceSerializationPrefix(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	s := strings.ToLower(string(b[:min(len(b), 5)]))
	for _, p := range [...]string{"eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
func referenceObjectPrefix(b []byte) bool {
	return len(b) >= 4 && strings.EqualFold(string(b[:4]), "aced")
}
func referenceTransferPrefix(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	switch string(b[:3]) {
	case "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE":
		return true
	}
	return b[0] == 'P' && strings.IndexByte("DHCGK", b[1]) >= 0
}
func referencePrototypeKey(k string) bool {
	if len(k) < 5 {
		return false
	}
	if strings.ContainsAny(k, "[]") {
		return true
	}
	bits, _ := fieldplan.PrototypeOnly().Matches([]byte(k))
	return bits&(1<<fieldplan.FactPrototype) != 0
}
