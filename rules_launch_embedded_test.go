package secvec

import "testing"

func TestEmbeddedOperationBoundaries(t *testing.T) {
	for _, row := range []struct {
		input string
		want  bool
	}{
		{`SELECT system('pwd')`, true},
		{`select SYS_EXEC ( 'uname -s' );`, true},
		{`SELECT system('title')`, false},
		{`SELECT system('pwd'`, false},
		{`SELECT system('pwd') as label`, false},
		{`SELECT subsystem('pwd')`, false},
		{`SELECT * FROM sample WHERE cmd='pwd'`, false},
		{`\input{|"pwd"}`, true},
		{`\input{pwd}`, false},
		{`\input{|"pwd"} template`, false},
		{`\input{|"title"}`, false},
		{`\immediate\write18{uname -s}`, true},
		{`\immediate\write18{uname -s`, false},
		{`\write16{pwd}`, false},
		{`\caption{\input{|"pwd"}}`, false},
		{`https://sample.invalid/?name='; pwd; #`, true},
		{`https://sample.invalid/?name='; pwd&note= #`, false},
		{`https://sample.invalid/?name='; field; #`, false},
	} {
		if got := embeddedOperation([]byte(row.input)); got != row.want {
			t.Errorf("%q got %t", row.input, got)
		}
	}
	for _, row := range []struct {
		value string
		want  bool
	}{
		{`{"title":"name'; pwd #"}`, true},
		{`{"title":"name'; pwd"}`, false},
		{`{"title":"name';","another":"pwd #"}`, false},
		{`{"title":"name; pwd #"}`, false},
		{`{"title":"name'; pwd # more"}`, false},
	} {
		if p := structuredArgument([]byte(row.value)); (p.family == ClassCMDi) != row.want {
			t.Errorf("%q got %+v", row.value, p)
		}
	}
}
