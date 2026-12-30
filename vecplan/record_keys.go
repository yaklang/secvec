package vecplan

import "github.com/yaklang/minirehs/ragel"

// RecordKeys declares bounded key and layout evidence for local grammar activation.
func RecordKeys(maxDepth int) *ragel.JSONKeyPlan {
	strings, err := ragel.CompileASCIIClassifier([]string{
		"(?i:content-length|transfer-encoding|content_length|transfer_encoding)",
		"__proto__|constructor|prototype",
	}, 256)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileJSONKeys(ragel.JSONKeySpec{Strings: strings, Initial: [256]uint64{'$': 1, '@': 1},
		Depth: maxDepth, MaxKeys: 1536, MaxPunctuation: 65536, MaxBytes: 262144})
	if err != nil {
		panic(err)
	}
	return p
}
