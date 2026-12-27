package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Accept a qualified name ending in a letter or a nonzero IP literal.
// Neither shape alone establishes an operation.
func AddressSet() ragel.AddressSet {
	return ragel.AddressSet{Any: ragel.AddressAlphaEnd | ragel.AddressIPv4 | ragel.AddressIPv6, Exclude: ragel.AddressUnspecified}
}
