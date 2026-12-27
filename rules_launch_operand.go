package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"net/netip"
)

// A function name has a role only under the matching interpreter. Bind
// the argument interval to this call's own closing parenthesis.
type callOperand byte

const (
	callOrdinary callOperand = iota
	callDelay
	callConnection
	callSocketPair
)

func inlineOperand(program string, prefix, name []byte) callOperand {
	switch program {
	case "python":
		if string(name) == "sleep" && launchReceiverIs(prefix, "time.") {
			return callDelay
		}
		if string(name) == "create_connection" && launchReceiverIs(prefix, "socket.") {
			return callSocketPair
		}
	case "php":
		if n := len(prefix); n == 0 || prefix[n-1] != ';' && prefix[n-1] != ' ' && prefix[n-1] != '\'' && prefix[n-1] != '"' {
			return callOrdinary
		}
		switch string(name) {
		case "sleep":
			return callDelay
		case "fsockopen", "pfsockopen":
			return callConnection
		}
	}
	return callOrdinary
}

func (k callOperand) complete(b []byte) bool {
	switch k {
	case callOrdinary:
		return true
	case callDelay:
		return delayValue(trimScalar(b))
	case callSocketPair:
		b = trimScalar(b)
		if len(b) < 3 || b[0] != '(' || b[len(b)-1] != ')' {
			return false
		}
		b = b[1 : len(b)-1]
	}
	dst, port, ok := takeOperand(b, ',')
	dst = trimScalar(dst)
	if !ok || len(dst) < 3 || (dst[0] != '"' && dst[0] != '\'') || dst[len(dst)-1] != dst[0] {
		return false
	}
	return connectionHost(dst[1:len(dst)-1]) && connectionPort(trimScalar(port))
}

func delayValue(b []byte) bool {
	return len(b) > 0 && len(b) <= 5 && b[0] != '0' && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitDecimal)
}

func connectionPort(b []byte) bool {
	var padded bool
	return validDecimalPort(b, &padded) && !padded
}

func connectionHost(host []byte) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if qualifiedName(host) && isASCIIAlphaByte(host[len(host)-1]) {
		return true
	}
	addr, err := netip.ParseAddr(string(host))
	return err == nil && addr.Zone() == "" && !addr.IsUnspecified()
}
