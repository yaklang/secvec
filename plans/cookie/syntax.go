package cookieplan

import "github.com/yaklang/minirehs/ragel"

// Syntax declares raw assignment and fragment boundaries. Quotation is
// evidence about value edges, not permission to join two physical entries.
func Syntax() ragel.ListSyntax {
	return ragel.ListSyntax{
		Separator: ';', Assign: '=', Quote: '"', Prefix: ':', Trim: " \t\r\n",
		NameBytes: "!#$%&'*+-.^_\x60|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	}
}
