package secvec

import "github.com/yaklang/minirehs/morpheme"

// Settings are complete, passive configuration records only. The caller
// retains all independent execution, file-role and policy obligations.
type settingEvidence struct{ assignments, elements bool }

func passiveSettingFacts(r morpheme.FieldLayout) settingEvidence {
	if r.Len() == 0 {
		return settingEvidence{}
	}
	if r.Is(0, "<") {
		return settingEvidence{elements: settingsTree(r)}
	}
	var seen uint16
	for i := 0; i < r.Len(); {
		if i != 0 && !r.NewLine(i) || !r.Is(i+1, "=") || r.NewLine(i+1) || !r.PositiveInteger(i+2) || r.NewLine(i+2) {
			return settingEvidence{}
		}
		var bit uint16
		const bytes = 3
		for j, name := range [...]string{"memory_limit", "post_max_size", "upload_max_filesize", "max_input_vars", "max_execution_time", "max_input_time", "max_file_uploads"} {
			if r.Is(i, name) {
				bit = 1 << j
				break
			}
		}
		if bit == 0 || seen&bit != 0 {
			return settingEvidence{}
		}
		seen |= bit
		i += 3
		if bit < 1<<bytes && r.Joined(i) && (r.Is(i, "K") || r.Is(i, "M") || r.Is(i, "G")) {
			i++
		}
	}
	return settingEvidence{assignments: seen != 0}
}

func settingsTree(r morpheme.FieldLayout) bool {
	start := 0
	if r.Is(1, "?") {
		for i, v := range [...]string{"<", "?", "xml", "version", "=", `"1.0"`, "?", ">"} {
			if !r.Is(i, v) {
				return false
			}
			start++
		}
	}
	tree := r.ElementTree(start)
	nodes := tree.Nodes()
	if len(nodes) < 4 || !tree.Is(0, "configuration") || nodes[0].Attributes() != 0 || !tree.Is(1, "system.webServer") || nodes[1].Parent != 0 || nodes[1].Attributes() != 0 || nodes[2].Parent != 1 || nodes[2].Attributes() != 0 {
		return false
	}
	if tree.Is(2, "defaultDocument") {
		if len(nodes) < 5 || !tree.Is(3, "files") || nodes[3].Parent != 2 || nodes[3].Attributes() != 0 {
			return false
		}
		added := false
		for i := 4; i < len(nodes); i++ {
			n := nodes[i]
			if n.Parent != 3 {
				return false
			}
			if i == 4 && tree.Is(i, "clear") && n.Attributes() == 0 {
				continue
			}
			k, v := n.Attribute(0)
			if !tree.Is(i, "add") || n.Attributes() != 1 || !r.Is(k, "value") || !(r.QuotedWord(v, ".htm") || r.QuotedWord(v, ".html")) {
				return false
			}
			added = true
		}
		return added
	}
	if !tree.Is(2, "staticContent") {
		return false
	}
	for i := 3; i < len(nodes); i++ {
		n := nodes[i]
		if n.Parent != 2 || n.Attributes() != 2 || !tree.Is(i, "mimeMap") {
			return false
		}
		ext, value := n.Attribute(0)
		mime, kind := n.Attribute(1)
		if r.Is(ext, "mimeType") {
			ext, mime, value, kind = mime, ext, kind, value
		}
		if !r.Is(ext, "fileExtension") || !r.Is(mime, "mimeType") {
			return false
		}
		ok := false
		for _, pair := range [...][2]string{{`".png"`, `"image/png"`}, {`".gif"`, `"image/gif"`}, {`".jpg"`, `"image/jpeg"`}, {`".jpeg"`, `"image/jpeg"`}, {`".webp"`, `"image/webp"`}} {
			if r.Is(value, pair[0]) && r.Is(kind, pair[1]) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
