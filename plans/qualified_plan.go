package plans

import "github.com/yaklang/minirehs/ragel"

// MediaSyntax is shared by content metadata and nested part attributes.
func MediaSyntax() ragel.QualifiedSyntax {
	return ragel.QualifiedSyntax{Names: fieldNameBytes, Trim: " \t\r\n\v\f", Padding: " \t", Invalid: "\x00\r\n",
		Qualifier: '/', Separator: ';', Assign: '=', Quote: '"', OtherQuote: '\'', Escape: '\\', Joined: ','}
}
