package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func delayValue(b []byte) bool {
	return len(b) > 0 && len(b) <= 5 && b[0] != '0' && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitDecimal)
}

func connectionPort(b []byte) bool {
	var padded bool
	return validDecimalPort(b, &padded) && !padded
}

func connectionHost(host []byte) bool {
	f := ragel.InspectAddress(host)
	return fieldplan.AddressSet().Matches(f)
}
