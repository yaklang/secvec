// Command secvec-http-param extracts one explicitly labelled request field
// per JSONL record. The result is the input to train.py. Request-level
// labels must never be broadcast to sibling fields.
//
// Each line has split (train, calibration, validation), request (base64 HTTP
// bytes), location, name, and label (benign or attack). The location/name
// pair must designate exactly one retained parameter unless a zero-based
// occurrence is supplied for a repeated field.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/yaklang/secvec"
)

type example struct {
	Split      string               `json:"split"`
	Request    []byte               `json:"request"`
	Location   secvec.ParamLocation `json:"location"`
	Name       string               `json:"name"`
	Label      string               `json:"label"`
	Occurrence *int                 `json:"occurrence,omitempty"`
}

func extract(input io.Reader, output io.Writer) error {
	ws := new(secvec.FlowWorkspace)
	r := bufio.NewScanner(input)
	r.Buffer(nil, 2<<20)
	var buf [4 + 4*secvec.DimPVec2x]byte
	splits := map[string]byte{"train": 0, "calibration": 1, "validation": 2}
	labels := map[string]byte{"benign": 0, "attack": 1}
	// Only keep digests in the split audit. Check routes independently of
	// hosts, including dynamic path values normalized by the HTTP parser.
	owners := make(map[[32]byte]byte)
	for line := 1; r.Scan(); line++ {
		var ex example
		if err := json.Unmarshal(r.Bytes(), &ex); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		split, ok := splits[ex.Split]
		label, valid := labels[ex.Label]
		if !ok || !valid {
			return fmt.Errorf("line %d: unknown label or split", line)
		}
		fd, views := secvec.DissectHTTPModelParamsInto(ex.Request, nil, ws)
		idx, occurrence := -1, 0
		for i := range fd.Params {
			p := &fd.Params[i]
			if p.Location == ex.Location && p.Name == ex.Name {
				occurrence++
				if ex.Occurrence != nil && *ex.Occurrence != occurrence-1 {
					continue
				}
				if idx >= 0 {
					return fmt.Errorf("line %d: ambiguous target", line)
				}
				idx = i
			}
		}
		host := fd.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if idx < 0 || host == "" || ws.ScanStats().Incomplete {
			return fmt.Errorf("line %d: missing target, host or incomplete request", line)
		}
		_, route, _ := strings.Cut(fd.EndpointTemplate, " ")
		value := fd.Params[idx].Value
		keys := []string{"host:" + host, "route:" + route, "value:" + value}
		// Also catch equivalent fields carried as URL-encoded values.
		if plain, err := url.QueryUnescape(value); err == nil && plain != value {
			keys = append(keys, "value:"+plain)
		}
		for _, key := range keys {
			h := sha256.Sum256([]byte(key))
			if old, exists := owners[h]; exists && old != split {
				return fmt.Errorf("line %d: cross-split overlap (%s)", line, strings.SplitN(key, ":", 2)[0])
			}
			owners[h] = split
		}
		buf[0], buf[1] = split, label
		for j, v := range views[idx] {
			binary.LittleEndian.PutUint32(buf[4+4*j:], math.Float32bits(v))
		}
		if _, err := output.Write(buf[:]); err != nil {
			return err
		}
	}
	return r.Err()
}

func main() {
	w := bufio.NewWriter(os.Stdout)
	err := extract(os.Stdin, w)
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
