package plans

import "github.com/yaklang/minirehs/ragel"

// StatusWords maps three wire digits to their value plus one. Zero denotes
// a missing or malformed token. The reader advances with the status field.
var statusWords = func() *ragel.ExactWords {
	var words [1000]string
	for i := range words {
		words[i] = string([]byte{byte(i/100) + '0', byte(i/10%10) + '0', byte(i%10) + '0'})
	}
	dict, err := ragel.CompileExactWords(words[:])
	if err != nil {
		panic(err)
	}
	return dict
}()

func StatusWords() *ragel.ExactWords { return statusWords }

func StatusValue(token uint16) int {
	if token == 0 || token > 1000 {
		return 0
	}
	return int(token) - 1
}
