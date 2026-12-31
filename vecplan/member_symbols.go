package vecplan

// Membership is evaluated against a single committed spelling. A hit
// expresses an alphabet constraint, never absence of a security signal.
type ByteAlphabet [4]uint64

func DeclareAlphabet(symbols string) (out ByteAlphabet) {
	for i := 0; i < len(symbols); i++ {
		b := symbols[i]
		out[b>>6] |= 1 << (b & 63)
	}
	return
}
func (a ByteAlphabet) Covers(m [4]uint64) bool {
	return m[0]&^a[0]|m[1]&^a[1]|m[2]&^a[2]|m[3]&^a[3] == 0
}

const basicLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
const decimalSet = "0123456789"

var labelAlphabet = DeclareAlphabet(basicLetters + decimalSet + "-_.")
var wordAlphabet = DeclareAlphabet(basicLetters + decimalSet + "-_")
var spacedAlphabet = DeclareAlphabet(basicLetters + decimalSet + "-_ .")
var recordAlphabet = DeclareAlphabet(basicLetters + decimalSet + "-_:./+=?&[]{}|~ ,\"")

func LabelAlphabet() ByteAlphabet   { return labelAlphabet }
func WordAlphabet() ByteAlphabet    { return wordAlphabet }
func CaptionAlphabet() ByteAlphabet { return spacedAlphabet }
func RecordAlphabet() ByteAlphabet  { return recordAlphabet }
