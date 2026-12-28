package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// An option-bearing environment assignment and the consuming program
// must belong to one launch. Folding key or option case can change its
// meaning. Replay at most the real percent layer, never the search view.
func (s *launchState) originalLaunch(c *ragel.ActionCtx) bool {
	if c.Track() != ragel.TrackDecoded || c.RawLen() > 3*512 || c.Stats().URLEncBytes == 0 || c.Stats().NestedLayers > 1 {
		return false
	}
	plan := uriTextPlan
	if c.Stats().QueryPlusDecoded {
		plan = formTextPlan
	}
	spec := s.settingCaseSpec()
	return plan.EvalTrackCase(c, spec)
}

func stageDirPrefixLen(b []byte) int {
	switch {
	case operandStarts(b, "/tmp/"):
		return 5
	case operandStarts(b, "/var/tmp/"):
		return 9
	case operandStarts(b, "/dev/shm/"):
		return 9
	}
	return 0
}

func (s *launchState) settingCaseSpec() ragel.PercentTrackCaseSpec {
	spec := ragel.PercentTrackCaseSpec{
		MaxRawBytes:    3 * 512,
		MaxTrackBytes:  512,
		UpperStart:     int(s.settingAt),
		UpperEnd:       int(s.settingEnd),
		UpperStopByte:  '=',
		UpperMinLen:    2,
		UpperMaxLen:    24,
		UpperExtraByte: '_',
	}
	addSpan := func(lo, hi int) {
		if lo < hi && spec.AllowMixedCount < len(spec.AllowMixedSpans) {
			spec.AllowMixedSpans[spec.AllowMixedCount] = ragel.PercentTrackSpan{Start: uint16(lo), End: uint16(hi)}
			spec.AllowMixedCount++
		}
	}
	b := s.buf[:s.n]
	if int(s.settingEnd) <= len(b) && s.settingAt < s.settingEnd {
		w := b[s.settingAt:s.settingEnd]
		if eq := findByte(w, '='); eq >= 0 {
			valLo := int(s.settingAt) + eq + 1
			valHi := int(s.settingEnd)
			if valHi-valLo >= 2 && (b[valLo] == '\'' || b[valLo] == '"') && b[valHi-1] == b[valLo] {
				valLo++
				valHi--
			}
			v := b[valLo:valHi]
			switch s.args.name {
			case "shared_library", "bash_startup":
				if pl := stageDirPrefixLen(v); pl > 0 {
					addSpan(valLo+pl, valHi)
				}
			case "loader", "python_path":
				if pl := stageDirPrefixLen(v); pl > 0 {
					addSpan(valLo+pl, valHi)
				} else if col := findByte(v, ':'); col >= 0 {
					addSpan(valLo+col+1, valHi)
				}
			case "node_module":
				if eq2 := findByte(v, '='); eq2 >= 0 {
					pLo := valLo + eq2 + 1
					if pl := stageDirPrefixLen(b[pLo:valHi]); pl > 0 {
						addSpan(pLo+pl, valHi)
					}
				} else if sp := findByte(v, ' '); sp >= 0 {
					pLo := valLo + sp
					for pLo < valHi && (b[pLo] == ' ' || b[pLo] == '\t') {
						pLo++
					}
					if pl := stageDirPrefixLen(b[pLo:valHi]); pl > 0 {
						addSpan(pLo+pl, valHi)
					}
				}
			case "ruby_module":
				pLo := valLo + 2
				for pLo < valHi && trimWSLUT[b[pLo]] {
					pLo++
				}
				if pl := stageDirPrefixLen(b[pLo:valHi]); pl > 0 {
					addSpan(pLo+pl, valHi)
				}
			case "java_agent":
				if col := findByte(v, ':'); col >= 0 {
					pLo := valLo + col + 1
					if pl := stageDirPrefixLen(b[pLo:valHi]); pl > 0 {
						addSpan(pLo+pl, valHi)
					}
				}
			case "git_ssh":
				// Allow mixed case inside trailing operand args (e.g. uname -X / printenv VAR)
				if idx := findByte(v, ' '); idx >= 0 {
					p := valLo + idx
					for p < valHi && trimWSLUT[b[p]] {
						p++
					}
					if p+2 < valHi && b[p] == '-' && b[p+1] == 'c' {
						p += 2
						for p < valHi && trimWSLUT[b[p]] {
							p++
						}
						if sp := findByte(b[p:valHi], ' '); sp >= 0 {
							addSpan(p+sp+1, valHi)
						}
					}
				}
			}
		}
	}
	n := s.args.n
	switch s.args.name {
	case "shared_library":
		if n == 1 {
			lo, hi := int(s.args.slots[0].lo), int(s.args.slots[0].hi)
			if hi <= len(b) {
				w0 := b[lo:hi]
				if len(w0) >= 9 && string(w0[:9]) == "/usr/bin/" {
					addSpan(lo+9, hi)
				} else if len(w0) >= 5 && string(w0[:5]) == "/bin/" {
					addSpan(lo+5, hi)
				} else if sp := findByte(w0, ' '); sp >= 0 {
					addSpan(lo+sp+1, hi)
				}
			}
		}
	case "loader":
		if n == 1 {
			lo, hi := int(s.args.slots[0].lo), int(s.args.slots[0].hi)
			if hi <= len(b) {
				if sp := findByte(b[lo:hi], ' '); sp >= 0 {
					addSpan(lo+sp+1, hi)
				}
			}
		}
	case "python_path", "node_module", "ruby_module":
		if n == 2 {
			addSpan(int(s.args.slots[1].lo), int(s.args.slots[1].hi))
		}
	case "java_agent":
		if n == 2 {
			lo, hi := int(s.args.slots[1].lo), int(s.args.slots[1].hi)
			if hi <= len(b) && string(b[lo:hi]) != "-version" && string(b[lo:hi]) != "--version" {
				addSpan(lo, hi)
			}
		} else if n == 3 {
			addSpan(int(s.args.slots[2].lo), int(s.args.slots[2].hi))
		}
	case "bash_startup", "git_ssh":
		if n == 3 {
			addSpan(int(s.args.slots[2].lo), int(s.args.slots[2].hi))
		}
	}
	return spec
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
