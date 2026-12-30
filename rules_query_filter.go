package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// The JSON reader supplies key, open and value events in grammar order.
// Certify one data property with bounded, typed operands only. Do not
// interpret a second record, duplicate property or partial value as data.
type searchShape struct {
	phase searchPhase
	first vecplan.MemberRole
	n     uint8
}

type searchPhase uint8

const (
	searchRoot searchPhase = iota
	searchProperty
	searchObject
	searchOperator
	searchBoolean
	searchBound
	searchSecondBound
	searchArray
	searchItems
	searchElement
	searchNumericOp
	searchNumber
	searchDone
	searchInvalid
)

func (s *searchShape) open(depth int, c byte) {
	switch {
	case depth == 0 && c == '{' && s.phase == searchRoot:
		s.phase = searchProperty
	case depth == 1 && c == '{' && s.phase == searchObject:
		s.phase = searchOperator
	case depth == 2 && c == '[' && s.phase == searchArray:
		s.phase = searchItems
	case depth == 2 && c == '{' && s.phase == searchElement:
		s.phase = searchNumericOp
	default:
		s.phase = searchInvalid
	}
}

func (s *searchShape) key(depth int, b []byte, k vecplan.MemberRole) {
	if s.phase == searchInvalid {
		return
	}
	switch {
	case depth == 1 && s.phase == searchProperty && k == vecplan.MemberOther && dataProperty(b):
		s.phase = searchObject
		return
	case depth == 2 && s.phase == searchOperator:
		s.first = k
		switch string(b) {
		case "$exists":
			s.phase = searchBoolean
			return
		case "$nin":
			s.phase = searchArray
			return
		case "$elemMatch":
			s.phase = searchElement
			return
		case "$gt", "$gte", "$lt", "$lte":
			s.phase = searchBound
			return
		}
	case depth == 2 && s.phase == searchSecondBound && k != s.first, depth == 3 && s.phase == searchNumericOp:
		switch string(b) {
		case "$gt", "$gte", "$lt", "$lte":
			if depth == 3 {
				s.phase = searchNumber
			} else {
				s.phase = searchBound
			}
			return
		}
	}
	s.phase = searchInvalid
}

func (s *searchShape) value(depth int, v []byte, text bool) {
	if s.phase == searchInvalid {
		return
	}
	switch {
	case depth == 2 && s.phase == searchBoolean && !text && (string(v) == "true" || string(v) == "false"):
		s.phase = searchDone
	case depth == 2 && s.phase == searchBound && text && len(v) >= 12 && isISODateOrTimestamp(v[1:len(v)-1]):
		s.n++
		if s.n == 1 {
			s.phase = searchSecondBound
		} else {
			s.phase = searchDone
		}
	case depth == 3 && s.phase == searchItems && s.n < 16 && text && len(v) >= 3 && len(v) <= 50:
		if privilegedMember(vecplan.MemberAccessRole, v) {
			s.phase = searchInvalid
			return
		}
		for _, c := range v[1 : len(v)-1] {
			if !sqlNameByte(c) && c != '-' {
				s.phase = searchInvalid
				return
			}
		}
		s.n++
	case depth == 3 && s.phase == searchNumber && !text && len(v) <= 16 && fieldplan.TokenUnit(v).HasAny(fieldplan.UnitDecimal):
		s.phase = searchDone
	default:
		s.phase = searchInvalid
	}
}

func (s *searchShape) closed() bool {
	return s.phase == searchDone || s.phase == searchItems && s.n > 0
}

func dataProperty(k []byte) bool {
	if len(k) == 0 || len(k) > 48 || !isASCIIAlphaByte(k[0]) {
		return false
	}
	start := 0
	for i := 0; i <= len(k); i++ {
		if i < len(k) {
			if !sqlNameByte(k[i]) {
				return false
			}
			if k[i] != '_' && !(i > start && k[i] >= 'A' && k[i] <= 'Z' && k[i-1] >= 'a' && k[i-1] <= 'z') {
				continue
			}
		}
		token := k[start:i]
		if len(token) == 0 || identityTarget(argumentMember(token)) || eqFoldASCII(token, "auth") || eqFoldASCII(token, "access") || eqFoldASCII(token, "permission") || eqFoldASCII(token, "prototype") || eqFoldASCII(token, "constructor") {
			return false
		}
		start = i
		if i < len(k) && k[i] == '_' {
			start++
		}
	}
	return true
}

func isISODateOrTimestamp(b []byte) bool {
	// YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS(.sss)(Z|+HH:MM)
	if len(b) < 10 || len(b) > 35 {
		return false
	}
	for _, idx := range [...]int{0, 1, 2, 3, 5, 6, 8, 9} {
		if b[idx] < '0' || b[idx] > '9' {
			return false
		}
	}
	if b[4] != '-' || b[7] != '-' {
		return false
	}
	if len(b) == 10 {
		return true
	}
	if b[10] != 'T' && b[10] != 't' && b[10] != ' ' {
		return false
	}
	for i := 11; i < len(b); i++ {
		c := b[i]
		if !((c >= '0' && c <= '9') || c == ':' || c == '.' || c == '+' || c == '-' || c == 'Z' || c == 'z') {
			return false
		}
	}
	return true
}

func closedQueryCollision(raw []byte, family string) bool {
	switch family {
	case ClassNoSQLiLDAPi, ClassCodeWebShell, ClassSQLi:
		if b := trimScalar(raw); len(b) > 0 && b[0] == '{' {
			_, ok := analyzeArgument(b)
			return ok
		}
		return closedDirectorySearch(raw)
	}
	return false
}
