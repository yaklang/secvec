package secvec_tests

import (
	"testing"
)

func TestCallOperandRoles(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, row := range []struct {
		text string
		want bool
	}{
		{`python -c 'import time; time.sleep(2)'`, true},
		{`python3 -c 'time.sleep(0)'`, false},
		{`python3 -c 'time.sleep(other())'`, false},
		{`python3 -c 'other.time.sleep(5)'`, false},
		{`python3 -c 'time.sleep(5,10)'`, false},
		{`python3 -c 'print("time.sleep(5)")'`, false},
		{`python3 -c 'socket.create_connection(("node.invalid", 9000))'`, true},
		{`python3 -c 'socket.create_connection("node.invalid", 9000)'`, false},
		{`python3 -c 'other.create_connection(("node.invalid", 9000))'`, false},
		{`python3 -c 'socket.create_connection(("node.invalid", 9000)'`, false},
		{`python3 -c 'socket.create_connection(("node.invalid", 9000, 8000))'`, false},
		{`php -r 'fsockopen("node.invalid", 8000);'`, true},
		{`php -r 'fsockopen("node.invalid", 70000);'`, false},
		{`php -r 'fsockopen("node.invalid"); label(8000);'`, false},
		{`php -r 'obj.fsockopen("node.invalid", 8000);'`, false},
		{`timeout 15 sleep 2`, true},
		{`timeout 15 sleep 0`, false},
		{`nc 192.0.2.11 65535`, true},
		{`nc name.invalid 65536`, false},
		{`nc name.invalid 0`, false},
		{`nc name.invalid 009`, false},
		{`nc 192.0.2.256 8000`, false},
		{`nc 192.0.2.2 9000 extra`, false},
		{`nc name 8000`, false},
		{`nc host.invalid:8000`, false},
		{`guide nc node.invalid 9000`, false},
	} {
		if got := launch([]byte(row.text)); got != row.want {
			t.Errorf("%q got %v, want %v", row.text, got, row.want)
		}
	}
}
