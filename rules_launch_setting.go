package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// An option-bearing environment assignment and the consuming program
// must belong to one launch. Folding key or option case can change its
// meaning. Replay at most the real percent layer, never the search view.
func (s *launchState) originalLaunch(c *ragel.ActionCtx) bool {
	raw := c.RawInput()
	if c.Track() != ragel.TrackDecoded || len(raw) > 3*512 || c.Stats().URLEncBytes == 0 || c.Stats().NestedLayers > 1 {
		return false
	}
	var buf [3 * 512]byte
	b, ok := fieldPercentText(c.Scratch(), raw, c.Stats().QueryPlusDecoded, buf[:0])
	return ok && len(b) == len(c.TrackBytes()) && s.validSource(b) && completeLaunchBytes(b)
}

func originalSetting(b []byte) bool {
	k, _, ok := takeOperand(b, '=')
	if !ok || len(k) < 2 || len(k) > 24 {
		return false
	}
	for _, c := range k {
		if c != '_' && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

func settingName(k []byte) bool {
	return eqFoldASCII(k, "GIT_SSH_COMMAND") || eqFoldASCII(k, "NODE_OPTIONS") || eqFoldASCII(k, "RUBYOPT") ||
		eqFoldASCII(k, "JAVA_TOOL_OPTIONS") || eqFoldASCII(k, "JDK_JAVA_OPTIONS") || eqFoldASCII(k, "_JAVA_OPTIONS")
}

func (s *launchState) beginSetting(w []byte) bool {
	k, v, ok := takeOperand(w, '=')
	if !ok || len(v) == 0 || len(k) > 24 {
		return false
	}
	v = unquoteOperand(v)
	name := ""
	switch {
	case eqFoldASCII(k, "LD_PRELOAD"), eqFoldASCII(k, "DYLD_INSERT_LIBRARIES"):
		if fieldplan.TokenUnit(v).HasAny(fieldplan.UnitStage) && fileType(v, ".so", ".dylib") {
			name = "shared_library"
		}
	case eqFoldASCII(k, "PATH"), eqFoldASCII(k, "PYTHONPATH"), eqFoldASCII(k, "LD_LIBRARY_PATH"), eqFoldASCII(k, "DYLD_LIBRARY_PATH"):
		dir, _, _ := takeOperand(v, ':')
		if fieldplan.TokenUnit(dir).HasAny(fieldplan.UnitStage) || string(dir) == "/tmp" || string(dir) == "/var/tmp" {
			if eqFoldASCII(k, "PYTHONPATH") {
				name = "python_path"
			} else {
				name = "loader"
			}
		}
	case eqFoldASCII(k, "NODE_OPTIONS"):
		key, path, ok := takeOperand(v, '=')
		if !ok {
			key, path = programWord(v)
		}
		if (string(key) == "--require" || string(key) == "--import" || string(key) == "-r") && fieldplan.TokenUnit(path).HasAny(fieldplan.UnitStage) && fileType(path, ".js", ".cjs", ".mjs") {
			name = "node_module"
		}
	case eqFoldASCII(k, "RUBYOPT"):
		if operandStarts(v, "-r") && fieldplan.TokenUnit(browserSpace(v[2:])).HasAny(fieldplan.UnitStage) {
			name = "ruby_module"
		}
	case eqFoldASCII(k, "JAVA_TOOL_OPTIONS"), eqFoldASCII(k, "JDK_JAVA_OPTIONS"), eqFoldASCII(k, "_JAVA_OPTIONS"):
		opt, path, ok := takeOperand(v, ':')
		if ok && string(opt) == "-javaagent" && fieldplan.TokenUnit(path).HasAny(fieldplan.UnitStage) && fileType(path, ".jar") {
			name = "java_agent"
		}
	case eqFoldASCII(k, "BASH_ENV"):
		if fieldplan.TokenUnit(v).HasAny(fieldplan.UnitStage) {
			name = "bash_startup"
		}
	case eqFoldASCII(k, "GIT_SSH_COMMAND"):
		prog, args := programWord(v)
		opt, op := programWord(args)
		if fieldplan.ProgramClass(prog) == "shell" && string(opt) == "-c" && fieldplan.TokenUnit(op).HasAny(fieldplan.UnitOperation) {
			name = "git_ssh"
		}
	}
	if name == "" {
		return false
	}
	s.settingAt = uint16(s.start)
	s.settingEnd = uint16(s.start + len(w))
	s.args.name, s.args.posix = name, true
	s.phase, s.role = launchArguments, launchCommand
	return true
}

func settingAction(name string, w [][]byte) bool {
	if len(w) == 0 {
		return false
	}
	prog := programBase(w[0])
	switch name {
	case "loader":
		return len(w) == 1 && fieldplan.TokenUnit(w[0]).HasAny(fieldplan.UnitOperation)
	case "shared_library":
		return len(w) == 1 && (fieldplan.TokenUnit(w[0]).HasAny(fieldplan.UnitOperation) || len(prog) < len(w[0]) && fieldplan.TokenUnit(prog).HasAny(fieldplan.UnitNativeName))
	case "python_path":
		return len(w) == 2 && fieldplan.ProgramClass(w[0]) == "python" && fileType(w[1], ".py")
	case "node_module", "ruby_module":
		if len(w) != 2 || !fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitFile|fieldplan.UnitNativeName) {
			return false
		}
		return name == "node_module" && fieldplan.ProgramClass(w[0]) == "node" && fileType(w[1], ".js", ".cjs", ".mjs") ||
			name == "ruby_module" && fieldplan.ProgramClass(w[0]) == "ruby" && fileType(w[1], ".rb")
	case "java_agent":
		return string(prog) == "java" && (len(w) == 2 && (string(w[1]) == "-version" || string(w[1]) == "--version" || fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitNativeName)) ||
			len(w) == 3 && string(w[1]) == "-jar" && fileType(w[2], ".jar"))
	case "bash_startup":
		return string(prog) == "bash" && len(w) == 3 && string(w[1]) == "-c" && fieldplan.TokenUnit(w[2]).HasAny(fieldplan.UnitNativeName)
	case "git_ssh":
		return string(prog) == "git" && len(w) == 3 && (string(w[1]) == "fetch" || string(w[1]) == "pull" || string(w[1]) == "push") && fieldplan.TokenUnit(w[2]).HasAny(fieldplan.UnitNativeName)
	}
	return false
}
