package vecplan

import "github.com/yaklang/minirehs/ragel"

// Arithmetic, assignments and comparisons are evidence only. A syntactic
// equality in otherwise unrestricted text is not a classification.
func expressions() *ragel.ExpressionSpec {
	return &ragel.ExpressionSpec{
		Group: "()", Argument: ',', Decimal: '.', Exponent: "Ee", HexPrefix: "Xx",
		Gaps: ragel.GapSpace | ragel.GapLine | ragel.GapComment, MaxDepth: 16,
		Prefix: []ragel.Operator{
			{Text: "+", Operation: ragel.Positive, Precedence: 90},
			{Text: "-", Operation: ragel.Negative, Precedence: 90},
		},
		Infix: []ragel.Operator{
			{Text: ".", Operation: ragel.Member, Precedence: 100},
			{Text: "*", Operation: ragel.Times, Precedence: 80},
			{Text: "/", Operation: ragel.Divide, Precedence: 80},
			{Text: "%", Operation: ragel.Remainder, Precedence: 80},
			{Text: "+", Operation: ragel.Add, Precedence: 70},
			{Text: "-", Operation: ragel.Subtract, Precedence: 70},
			{Text: ">", Operation: ragel.Greater, Precedence: 60},
			{Text: "<", Operation: ragel.Less, Precedence: 60},
			{Text: ">=", Operation: ragel.GreaterEqual, Precedence: 60},
			{Text: "<=", Operation: ragel.LessEqual, Precedence: 60},
			{Text: "=", Operation: ragel.AssignOrEqual, Precedence: 50, RightAssociative: true},
			{Text: "==", Operation: ragel.Equal, Precedence: 50},
			{Text: "!=", Operation: ragel.NotEqual, Precedence: 50},
		},
	}
}
