package secvec

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The benchmark corpora are data-driven: all payload, HTTP flow, and transport/wire seeds live
// in the embedded JSONL files under datasets/ (payload/, flow/, wire/). External datasets can be
// loaded from disk with the Load*Dataset helpers below without changing code.
//
//go:embed datasets
var embeddedDatasets embed.FS

// BuiltinDatasetFS exposes the embedded datasets/ tree (payload/, flow/, wire/) so callers can
// load the default corpus with custom DatasetLoadOptions (for example, -expand=false).
func BuiltinDatasetFS() fs.FS {
	return embeddedDatasets
}

// DatasetLoadOptions controls deterministic JSONL dataset loading.
type DatasetLoadOptions struct {
	// ExpandVariants enables polymorphic payload expansion (URL encoding, case/whitespace
	// mutations, HTTP parameter views, etc.) for attack/benign payload seeds. It is false by
	// default for external real-world datasets; the built-in corpus opts in explicitly.
	ExpandVariants bool
	// HoldoutModulo implements deterministic template-isolated splits when a record does not
	// set "split": every Nth distinct group (N = HoldoutModulo, default 4) goes to Holdout,
	// matching the historical idx%4 == 3 rule. Same-group records always stay together.
	HoldoutModulo int
}

// defaultDatasetOptions is used by the built-in benchmark builders.
func defaultDatasetOptions() DatasetLoadOptions {
	return DatasetLoadOptions{ExpandVariants: true, HoldoutModulo: 4}
}

func (o DatasetLoadOptions) normalized() DatasetLoadOptions {
	if o.HoldoutModulo <= 0 {
		o.HoldoutModulo = 4
	}
	return o
}

// PayloadRecord is one JSONL payload seed (attack or benign). It intentionally mirrors the
// field names used by examples/datasets/payloads_hackskills_patt.jsonl so the same files can
// be loaded directly through LoadPayloadDataset.
type PayloadRecord struct {
	ID             string `json:"id,omitempty"`
	Label          string `json:"label"`
	Payload        string `json:"payload"`
	PayloadHex     string `json:"payload_hex,omitempty"` // binary-safe alternative to payload
	Split          string `json:"split,omitempty"`       // "train" / "holdout" / "" (auto by GroupKey)
	GroupKey       string `json:"group_key,omitempty"`
	SubType        string `json:"sub_type,omitempty"`
	EvasionLevel   string `json:"evasion_level,omitempty"`
	IsHardNegative bool   `json:"is_hard_negative,omitempty"`
	Source         string `json:"source,omitempty"`
	Expand         *bool  `json:"expand,omitempty"` // nil => DatasetLoadOptions.ExpandVariants
}

// FlowRecord is one JSONL HTTP request/response seed. When Repeat > 1 and Req contains a literal
// %d placeholder, the loader deterministically expands it (seq = recordIndex+rep) and applies a
// small latency jitter; Repeat <= 1 embeds the record exactly once.
type FlowRecord struct {
	ID        string  `json:"id,omitempty"`
	GroupKey  string  `json:"group_key,omitempty"`
	Split     string  `json:"split,omitempty"`
	Source    string  `json:"source,omitempty"`
	Req       string  `json:"req"`
	Resp      string  `json:"resp"`
	LatencyMs float64 `json:"latency_ms,omitempty"`
	ReqClass  string  `json:"req_class"`
	RespClass string  `json:"resp_class"`
	TfcClass  string  `json:"tfc_class"`
	Repeat    int     `json:"repeat,omitempty"`
}

// WireRecord is one JSONL transport/wire scenario seed. Wire carries structured L4/TLS/DNS/
// session telemetry; Req/Resp remain optional HTTP context.
type WireRecord struct {
	ID             string     `json:"id,omitempty"`
	GroupKey       string     `json:"group_key,omitempty"`
	Split          string     `json:"split,omitempty"`
	Source         string     `json:"source,omitempty"`
	Label          string     `json:"label"`
	IsHardNegative bool       `json:"is_hard_negative,omitempty"`
	Req            string     `json:"req,omitempty"`
	Resp           string     `json:"resp,omitempty"`
	LatencyMs      float64    `json:"latency_ms,omitempty"`
	Wire           *WireInput `json:"wire,omitempty"`
	Repeat         int        `json:"repeat,omitempty"`
	JitterMs       float64    `json:"jitter_ms,omitempty"`
}

// splitAssigner enforces zero template overlap: a group_key can only ever land in one split.
type splitAssigner struct {
	modulo     int
	labelCount map[string]int
	groupHold  map[string]bool
}

func newSplitAssigner(modulo int) *splitAssigner {
	if modulo <= 0 {
		modulo = 4
	}
	return &splitAssigner{
		modulo:     modulo,
		labelCount: make(map[string]int),
		groupHold:  make(map[string]bool),
	}
}

func (a *splitAssigner) resolve(explicit, label, groupKey string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "":
		if hold, ok := a.groupHold[groupKey]; ok {
			return hold, nil
		}
		idx := a.labelCount[label]
		a.labelCount[label] = idx + 1
		hold := idx%a.modulo == a.modulo-1
		a.groupHold[groupKey] = hold
		return hold, nil
	case "train":
		if hold, ok := a.groupHold[groupKey]; ok {
			if hold {
				return false, fmt.Errorf("group_key %q appears in both train and holdout", groupKey)
			}
			return false, nil
		}
		a.labelCount[label]++
		a.groupHold[groupKey] = false
		return false, nil
	case "holdout":
		if hold, ok := a.groupHold[groupKey]; ok {
			if !hold {
				return false, fmt.Errorf("group_key %q appears in both train and holdout", groupKey)
			}
			return true, nil
		}
		a.labelCount[label]++
		a.groupHold[groupKey] = true
		return true, nil
	default:
		return false, fmt.Errorf("invalid split %q (want train, holdout, or empty)", explicit)
	}
}

func defaultGroupKey(groupKey, id, label string, index int) string {
	if groupKey != "" {
		return groupKey
	}
	if id != "" {
		return id
	}
	return fmt.Sprintf("%s#%d", label, index+1)
}

// collectJSONLFiles resolves root into a deterministic, lexicographically sorted list of
// *.jsonl files. root may be a single JSONL file or a directory (walked recursively).
func collectJSONLFiles(fsys fs.FS, root string) ([]string, error) {
	if root == "" {
		root = "."
	}
	info, err := fs.Stat(fsys, root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}
	var files []string
	err = fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.EqualFold(path.Ext(p), ".jsonl") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// readJSONL streams non-empty, non-comment JSONL lines from one file. The scanner buffer is
// raised to 4 MiB so long HTTP transcripts are never truncated.
func readJSONL(fsys fs.FS, name string, fn func([]byte) error) error {
	f, err := fsys.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		if len(line) == 0 || bytes.HasPrefix(line, []byte("#")) || bytes.HasPrefix(line, []byte("//")) {
			continue
		}
		if err := fn(line); err != nil {
			return fmt.Errorf("%s:%d: %w", name, lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// fsForLocalPath builds an fs.FS rooted at a local file's parent directory (or the directory
// itself), keeping single-file and directory loading on the exact same code path.
func fsForLocalPath(p string) (fs.FS, string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, "", err
	}
	if info.IsDir() {
		return os.DirFS(p), ".", nil
	}
	return os.DirFS(filepath.Dir(p)), filepath.Base(p), nil
}

// replaceSeqPlaceholder substitutes literal %d tokens only, leaving URL-escaped percent
// sequences (%20, %2e, %3C, ...) untouched for real-world HTTP templates.
func replaceSeqPlaceholder(format string, seq int) string {
	return strings.ReplaceAll(format, "%d", strconv.Itoa(seq))
}

// LoadPayloadDatasetFS loads payload seeds from a single *.jsonl file or a directory tree
// under root, returning deterministic Train and Holdout splits with strict template isolation.
func LoadPayloadDatasetFS(fsys fs.FS, root string, opts DatasetLoadOptions) (train, holdout []Sample, err error) {
	opts = opts.normalized()
	files, err := collectJSONLFiles(fsys, root)
	if err != nil {
		return nil, nil, err
	}
	assigner := newSplitAssigner(opts.HoldoutModulo)
	seedIdx := make(map[string]int)
	rowIndex := 0
	for _, file := range files {
		err := readJSONL(fsys, file, func(line []byte) error {
			var rec PayloadRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return err
			}
			label := strings.TrimSpace(rec.Label)
			if label == "" {
				return errors.New("payload record is missing required \"label\"")
			}
			payload := rec.Payload
			if rec.PayloadHex != "" {
				raw, err := hex.DecodeString(rec.PayloadHex)
				if err != nil {
					return fmt.Errorf("invalid payload_hex: %w", err)
				}
				payload = string(raw)
			}
			if payload == "" {
				return errors.New("payload record is missing required \"payload\" or \"payload_hex\"")
			}
			idx := seedIdx[label]
			seedIdx[label] = idx + 1
			gk := defaultGroupKey(rec.GroupKey, rec.ID, label, rowIndex)
			hold, err := assigner.resolve(rec.Split, label, gk)
			if err != nil {
				return err
			}

			expand := opts.ExpandVariants
			if rec.Expand != nil {
				expand = *rec.Expand
			}
			var samples []Sample
			if expand && LookupClassMeta(label).IsAttack {
				samples = expandAttackVariants(label, payload, idx)
			} else if expand {
				samples = expandBenignVariants(label, benignSeed{val: payload, hardNeg: rec.IsHardNegative}, idx)
			} else {
				p4 := EmbedPayload4xString(payload)
				samples = []Sample{NewSampleSlice(label, p4[:], rec.IsHardNegative)}
			}
			for i := range samples {
				samples[i].GroupKey = gk
			}
			if hold {
				holdout = append(holdout, samples...)
			} else {
				train = append(train, samples...)
			}
			rowIndex++
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return train, holdout, nil
}

// LoadPayloadDataset loads payload seeds from a local *.jsonl file or directory.
func LoadPayloadDataset(p string, opts DatasetLoadOptions) (train, holdout []Sample, err error) {
	fsys, root, err := fsForLocalPath(p)
	if err != nil {
		return nil, nil, err
	}
	return LoadPayloadDatasetFS(fsys, root, opts)
}

// LoadFlowDatasetFS loads HTTP request/response seeds from a single *.jsonl file or directory
// tree and returns Request/Response/Traffic Train+Holdout splits.
func LoadFlowDatasetFS(fsys fs.FS, root string, opts DatasetLoadOptions) (reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold []Sample, err error) {
	opts = opts.normalized()
	files, err := collectJSONLFiles(fsys, root)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	assigner := newSplitAssigner(opts.HoldoutModulo)
	rowIndex := 0
	for _, file := range files {
		err := readJSONL(fsys, file, func(line []byte) error {
			var rec FlowRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return err
			}
			label := strings.TrimSpace(rec.ReqClass)
			if label == "" {
				label = strings.TrimSpace(rec.RespClass)
			}
			if label == "" {
				label = "flow"
			}
			gk := defaultGroupKey(rec.GroupKey, rec.ID, label, rowIndex)
			hold, err := assigner.resolve(rec.Split, label, gk)
			if err != nil {
				return err
			}
			repeat := rec.Repeat
			if repeat <= 0 {
				repeat = 1
			}
			templated := strings.Contains(rec.Req, "%d")
			for rep := 1; rep <= repeat; rep++ {
				reqText := rec.Req
				latency := rec.LatencyMs
				if repeat > 1 && templated {
					reqText = replaceSeqPlaceholder(rec.Req, rowIndex+rep)
					latency += float64(rep * 2)
				}
				reqRaw := []byte(reqText)
				respRaw := []byte(rec.Resp)
				vFull := EmbedHTTP2x(reqRaw, respRaw, FlowMeta{LatencyMs: latency})
				vReqOnly := EmbedRequest2x(reqRaw)

				if rec.ReqClass != "" {
					s1 := NewSampleSlice(rec.ReqClass, vFull[:], false)
					s2 := NewSampleSlice(rec.ReqClass, vReqOnly[:], false)
					s1.GroupKey, s2.GroupKey = gk, gk
					if hold {
						reqHold = append(reqHold, s1, s2)
					} else {
						reqTrain = append(reqTrain, s1, s2)
					}
				}
				if rec.RespClass != "" {
					s := NewSampleSlice(rec.RespClass, vFull[:], false)
					s.GroupKey = gk
					if hold {
						respHold = append(respHold, s)
					} else {
						respTrain = append(respTrain, s)
					}
				}
				if rec.TfcClass != "" {
					s := NewSampleSlice(rec.TfcClass, vFull[:], false)
					s.GroupKey = gk
					if hold {
						tfcHold = append(tfcHold, s)
					} else {
						tfcTrain = append(tfcTrain, s)
					}
				}
			}
			rowIndex++
			return nil
		})
		if err != nil {
			return nil, nil, nil, nil, nil, nil, err
		}
	}
	return reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold, nil
}

// LoadFlowDataset loads HTTP flow seeds from a local *.jsonl file or directory.
func LoadFlowDataset(p string, opts DatasetLoadOptions) (reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold []Sample, err error) {
	fsys, root, err := fsForLocalPath(p)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	return LoadFlowDatasetFS(fsys, root, opts)
}

// LoadWireDatasetFS loads transport/wire seeds from a single *.jsonl file or directory tree.
func LoadWireDatasetFS(fsys fs.FS, root string, opts DatasetLoadOptions) (train, holdout []Sample, err error) {
	opts = opts.normalized()
	files, err := collectJSONLFiles(fsys, root)
	if err != nil {
		return nil, nil, err
	}
	assigner := newSplitAssigner(opts.HoldoutModulo)
	rowIndex := 0
	for _, file := range files {
		err := readJSONL(fsys, file, func(line []byte) error {
			var rec WireRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return err
			}
			label := strings.TrimSpace(rec.Label)
			if label == "" {
				return errors.New("wire record is missing required \"label\"")
			}
			gk := defaultGroupKey(rec.GroupKey, rec.ID, label, rowIndex)
			hold, err := assigner.resolve(rec.Split, label, gk)
			if err != nil {
				return err
			}
			repeat := rec.Repeat
			if repeat <= 0 {
				repeat = 1
			}
			templated := strings.Contains(rec.Req, "%d")
			for rep := 1; rep <= repeat; rep++ {
				reqText := rec.Req
				latency := rec.LatencyMs
				if repeat > 1 && templated {
					reqText = replaceSeqPlaceholder(rec.Req, rowIndex+rep)
				}
				if repeat > 1 {
					latency += rec.JitterMs * float64(rep-1)
				}
				v4 := EmbedWire4x([]byte(reqText), []byte(rec.Resp), FlowMeta{LatencyMs: latency}, rec.Wire)
				sm := NewSampleSlice(label, v4[:], rec.IsHardNegative)
				sm.GroupKey = gk
				if hold {
					holdout = append(holdout, sm)
				} else {
					train = append(train, sm)
				}
			}
			rowIndex++
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return train, holdout, nil
}

// LoadWireDataset loads transport/wire seeds from a local *.jsonl file or directory.
func LoadWireDataset(p string, opts DatasetLoadOptions) (train, holdout []Sample, err error) {
	fsys, root, err := fsForLocalPath(p)
	if err != nil {
		return nil, nil, err
	}
	return LoadWireDatasetFS(fsys, root, opts)
}

// ---------------------------------------------------------------------------
// Deterministic polymorphic payload expansion (data-independent algorithms)
// ---------------------------------------------------------------------------

type benignSeed struct {
	val     string
	hardNeg bool
}

// toggleCaseAlt flips the case of alternating letters so SQL keywords survive case-insensitive
// WAF rules while the original template keeps its shape (deterministic polymorphism).
func toggleCaseAlt(s string) string {
	b := []byte(s)
	flip := false
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			if flip {
				b[i] = c - ('a' - 'A')
			}
			flip = !flip
		} else if c >= 'A' && c <= 'Z' {
			if !flip {
				b[i] = c + ('a' - 'A')
			}
			flip = !flip
		}
	}
	return string(b)
}

// expandAttackVariants generates deterministic polymorphic views of one attack seed. All
// variants inherit the seed's group key later, so they can never cross the train/holdout line.
func expandAttackVariants(cls, seed string, seedIdx int) []Sample {
	variants := []string{seed}

	// Variant 1: URL-encoded
	if cls != ClassDeserialization && cls != ClassSuspiciousObfusc {
		variants = append(variants, url.QueryEscape(seed))
	}
	// Variant 2: Benign prefix concatenation
	if cls == ClassSQLi || cls == ClassCMDi || cls == ClassXSS || cls == ClassPathTraversal || cls == ClassCRLF {
		variants = append(variants, fmt.Sprintf("item_%d%s", 100+seedIdx*7, seed))
	}
	// Variant 3: Whitespace / case / inline-comment polymorphism
	switch cls {
	case ClassSQLi:
		variants = append(variants, strings.ReplaceAll(seed, " ", "/**/"))
		variants = append(variants, toggleCaseAlt(seed))
	case ClassXSS:
		variants = append(variants, toggleCaseAlt(seed))
		variants = append(variants, strings.ReplaceAll(seed, "<", "&lt;"))
	case ClassCMDi:
		variants = append(variants, strings.ReplaceAll(seed, " ", "\t"))
	case ClassPathTraversal:
		variants = append(variants, strings.ReplaceAll(seed, "../", "%2e%2e%2f"))
	case ClassSSTI, ClassJNDI:
		variants = append(variants, "user_input="+seed)
	case ClassSSRF, ClassOpenRedirect:
		variants = append(variants, seed+"?ref=callback")
	default:
		variants = append(variants, seed+" ")
	}

	var out []Sample
	seen := make(map[string]bool)
	for _, vStr := range variants {
		if seen[vStr] {
			continue
		}
		seen[vStr] = true
		// Full 256d PVec4x slice (prefix [:64]==PVec, [:128]==PVec2x, [192:256]==WideSketch!)
		p4 := EmbedPayload4xString(vStr)
		out = append(out, NewSampleSlice(cls, p4[:], false))
	}
	// Additional prefix/suffix & POST-body / Query HTTP-contextualized views (kept in the same
	// seed split so no template ever leaks across Train/Holdout).
	wrappedPrefix := fmt.Sprintf("val_%d_%s", seedIdx+1, seed)
	if !seen[wrappedPrefix] && cls != ClassAuthTamper && cls != ClassOpenRedirect {
		p4 := EmbedPayload4xString(wrappedPrefix)
		out = append(out, NewSampleSlice(cls, p4[:], false))
	}

	// HTTP Query view (has_http_ctx = 1, param_loc = query)
	rawReq := fmt.Sprintf("GET /api/v1/resource?input=%s HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: nuclei/3.1\r\n\r\n",
		url.QueryEscape(seed))
	fd := DissectHTTP([]byte(rawReq), nil, FlowMeta{})
	if len(fd.Params) > 0 {
		p4 := Upgrade2xWithWire(fd.Params[0].Vec2x, nil, []byte(seed))
		out = append(out, NewSampleSlice(cls, p4[:], false))
	}
	// HTTP Form/Body view with 403 response context (has_http_ctx = 1, has_resp_ctx = 1)
	rawPost := fmt.Sprintf("POST /api/v2/action HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: curl/8.4.0\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npayload=%s",
		url.QueryEscape(seed))
	rawErrResp := "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"blocked\"}"
	fdPost := DissectHTTP([]byte(rawPost), []byte(rawErrResp), FlowMeta{LatencyMs: 12})
	for _, p := range fdPost.Params {
		if p.Location == LocBody {
			p4 := Upgrade2xWithWire(p.Vec2x, nil, []byte(seed))
			out = append(out, NewSampleSlice(cls, p4[:], false))
			break
		}
	}
	return out
}

// expandBenignVariants generates deterministic benign/hard-negative views of one anchor.
func expandBenignVariants(cls string, bs benignSeed, seedIdx int) []Sample {
	variants := []string{bs.val}
	switch cls {
	case ClassBenignNumeric:
		variants = append(variants, fmt.Sprintf("%d", 5000+seedIdx*137), fmt.Sprintf("%.2f", float64(seedIdx+1)*12.5))
	case ClassBenignAlphaIdent:
		variants = append(variants, bs.val+"_v2", "field_"+bs.val)
	case ClassBenignHashUUID:
		variants = append(variants, strings.ToUpper(bs.val), strings.ToLower(bs.val))
	case ClassBenignCodeJS:
		variants = append(variants, "/* bundle v2.4 */\n"+bs.val)
	case ClassBenignMarkupDoc:
		variants = append(variants, bs.val+"\n")
	case ClassBenignNaturalText:
		variants = append(variants, bs.val+" ", "Note: "+bs.val)
	case ClassBenignRegexRule:
		isRuleSig := strings.HasPrefix(bs.val, "alert ") || strings.HasPrefix(bs.val, "drop ") ||
			strings.HasPrefix(bs.val, "reject ") || strings.HasPrefix(bs.val, "SecRule ") ||
			strings.HasPrefix(bs.val, "rule ") || strings.Contains(bs.val, "\n")
		if strings.HasPrefix(bs.val, "^") && !strings.Contains(bs.val, "/") {
			variants = append(variants, "/"+bs.val+"/i")
		} else if !isRuleSig && !strings.Contains(bs.val, "'") {
			variants = append(variants, "pattern: '"+bs.val+"'")
		} else {
			variants = append(variants, "  "+bs.val+"\n")
		}
	case ClassBenignConfigLog:
		variants = append(variants, "# config-log-block\n"+bs.val)
	default:
		variants = append(variants, bs.val)
	}

	var out []Sample
	for _, vStr := range variants {
		p4 := EmbedPayload4xString(vStr)
		out = append(out, NewSampleSlice(cls, p4[:], bs.hardNeg))
	}
	// HTTP JSON body parameter view from real browser (has_http_ctx=1, has_resp_ctx=1)
	jsonRepl := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t")
	escapedJSON := jsonRepl.Replace(bs.val)
	rawReq := fmt.Sprintf("POST /api/v1/workspace/submit HTTP/1.1\r\nHost: portal.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\nAccept-Language: zh-CN,en;q=0.9\r\nSec-Fetch-Mode: cors\r\nContent-Type: application/json\r\n\r\n{\"content\":\"%s\"}", escapedJSON)
	rawResp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
	fd := DissectHTTP([]byte(rawReq), []byte(rawResp), FlowMeta{LatencyMs: 18})
	for _, p := range fd.Params {
		if p.Location == LocBody && p.Name == "content" {
			p4 := Upgrade2xWithWire(p.Vec2x, nil, []byte(bs.val))
			out = append(out, NewSampleSlice(cls, p4[:], bs.hardNeg))
			break
		}
	}
	// HTTP Query parameter view from browser
	rawGet := fmt.Sprintf("GET /app/view?q=%s HTTP/1.1\r\nHost: portal.example.com\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\nAccept-Language: en-US\r\n\r\n", url.QueryEscape(bs.val))
	fdGet := DissectHTTP([]byte(rawGet), []byte(rawResp), FlowMeta{LatencyMs: 14})
	for _, p := range fdGet.Params {
		if p.Location == LocQuery && p.Name == "q" {
			p4 := Upgrade2xWithWire(p.Vec2x, nil, []byte(bs.val))
			out = append(out, NewSampleSlice(cls, p4[:], bs.hardNeg))
			break
		}
	}
	// HTTP Form parameter view from CLI/SDK client with 401 response (prevents ScannerUA/401 shortcut on clean params!)
	rawCLI := fmt.Sprintf("POST /api/v1/check?k=%d HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: python-requests/2.31.0\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=%s",
		seedIdx, url.QueryEscape(bs.val))
	rawResp401 := "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":\"unauthorized\"}"
	fdCLI := DissectHTTP([]byte(rawCLI), []byte(rawResp401), FlowMeta{LatencyMs: 14})
	for _, p := range fdCLI.Params {
		if p.Location == LocBody && p.Name == "q" {
			p4 := Upgrade2xWithWire(p.Vec2x, nil, []byte(bs.val))
			out = append(out, NewSampleSlice(cls, p4[:], bs.hardNeg))
			break
		}
	}
	return out
}
