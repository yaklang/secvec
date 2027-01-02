package secvec_tests

import (
	"testing"
)

func TestOptionOwnership(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, r := range []struct {
		s    string
		want bool
	}{
		{"find . -exec pwd +", true},
		{"find . -exec pwd", false},
		{"find . -- -exec pwd +", false},
		{"tar --to-command=pwd -xf test.tar", true},
		{"tar -- --to-command=pwd", false},
		{"tar --file=--to-command=pwd", false},
		{"tar --to-command=unknown", false},
		{"git status -- --upload-pack=pwd", false},
		{"git status --format=pwd", false},
		{"awk 'BEGIN { print(label) }'", false},
		{"sed -n '3p' file.txt", false},
		{"source /tmp/preview", true},
		{"source /home/user/profile", false},
		{"cat <(pwd)", true},
		{"cat <(echo preview)", true},
		{"cat <(echo preview) extra", false},
		{"cat <(pwd", false},
		{"cat 'echo preview'", false},
		{"echo preview", false},
		{"sh <<< 'pwd'", true},
		{"sh <<< 'preview text'", false},
		{"sh <<< 'pwd' tail", false},
		{"PATH=/tmp/tools:$PATH pwd", true},
		{"path=/tmp/tools:$PATH pwd", false},
		{"PATH=/opt/tools:$PATH pwd", false},
		{"PATH=/tmp/tools:$PATH", false},
		{"PYTHONPATH=/tmp/assets viewer preview.py", false},
		{"PYTHONPATH=/tmp/assets python3 preview.txt", false},
	} {
		if got := launch([]byte(r.s)); got != r.want {
			t.Errorf("%q got %v", r.s, got)
		}
	}
}

func TestLaunchEnvironmentOwnership(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, v := range []string{
		"env PYTHONPATH=/tmp/site python3 view.py",
		"env RUBYOPT=-r/tmp/test_module ruby demo.rb",
		"NODE_OPTIONS='--require /tmp/test.js' node example.js",
		"JAVA_TOOL_OPTIONS=-javaagent:/tmp/example.jar java -version",
	} {
		if !launch([]byte(v)) {
			t.Errorf("missing launch %q", v)
		}
	}
	for _, v := range []string{
		"env PYTHONPATH=/tmp/site",
		"env PYTHONPATH=/tmp/site ruby example.rb",
		"env NODE_OPTIONS=--require=/tmp/tool.js viewer demo.js",
		"env NODE_OPTIONS=--require=/opt/app/tools.js node demo.js",
		"NODE_OPTIONS='' node demo.js",
		"NODE_OPTIONS=--require=/tmp/test.js node demo.txt",
		"env node_options=--require=/tmp/test.js node demo.js",
		"env RUBYOPT=-R/tmp/test_module ruby demo.rb",
		"env RUBYOPT=-r/tmp/test_module viewer demo.rb",
		"env JAVA_TOOL_OPTIONS=-version java -version",
		"env JAVA_TOOL_OPTIONS=-javaagent:/tmp/demo.txt java -version",
		"LD_PRELOAD=/tmp/test.so /home/example",
		"env GIT_SSH_COMMAND='git status' git fetch origin",
		"NODE_OPTIONS=--require=/tmp/test.js; node example.js",
	} {
		if launch([]byte(v)) {
			t.Errorf("unbound setting %q", v)
		}
	}
}

func TestLaunchOptionConsumers(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, v := range []string{
		"zip --test --unzip-command pwd archive.zip",
		"zip -T -TT pwd archive.zip",
		"git -c core.pager='sh -c pwd' log",
		"git -c core.sshCommand='sh -c pwd' fetch origin",
		"tar --to-command=sh -c pwd",
		"cat <(curl https://files.example.invalid/preview.sh)",
		"sendmail -X /tmp/session.log -t < sample.eml",
	} {
		if !launch([]byte(v)) {
			t.Errorf("missed %q", v)
		}
	}
	for _, v := range []string{
		"zip -t -tt pwd archive.zip", "zip -TT pwd archive.zip", "zip -T archive.zip",
		"zip -T -TT pwd archive.txt", "zip -T -TT pwd archive.zip extra", "zip -- -T -TT pwd archive.zip",
		"tar --to-command=sh -c", "tar --to-command=sh -c pwd note",
		"git -c color.ui='sh -c pwd' log", "git -c core.pager='sh -c pwd' status",
		"git -c core.sshCommand='sh -c pwd' status", "git -c core.sshCommand='sh -c pwd' fetch",
		"git -c core.pager='sh -c pwd' log -- beta", "git -c core.pager='sh -c pwd' -- log",
		"cat <(curl https://files.example.invalid/preview.txt)", "cat <(curl /tmp/local.sh)",
		"sendmail -x /tmp/session.log -t < sample.eml", "sendmail -X /opt/report.log -t < sample.eml",
	} {
		if launch([]byte(v)) {
			t.Errorf("accepted %q", v)
		}
	}
}
