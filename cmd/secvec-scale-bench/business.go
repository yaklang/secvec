//go:build minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	sv "github.com/yaklang/secvec"
)

// Go's struct decoder silently merges repeated keys. Read each key
// explicitly so a second spelling cannot change an operator's mapping.
func businessProfile(data []byte) (*sv.HTTPProfile, error) {
	invalid := errors.New("invalid business alias file")
	dec := json.NewDecoder(bytes.NewReader(data))
	take := func(want json.Delim) bool {
		token, err := dec.Token()
		return err == nil && token == want
	}
	if len(data) > 512<<10 || !utf8.Valid(data) || !take('[') {
		return nil, invalid
	}
	var aliases []sv.HTTPBusinessAlias
	for dec.More() {
		if len(aliases) == 256 || !take('{') {
			return nil, invalid
		}
		// Exactly three nonempty members, each required. A duplicate
		// would leave a role unset or the object open.
		var a sv.HTTPBusinessAlias
		for i := 0; i < 3; i++ {
			key, err := dec.Token()
			var v string
			if err != nil || dec.Decode(&v) != nil || v == "" || strings.ContainsRune(v, utf8.RuneError) {
				return nil, invalid
			}
			switch key {
			case "Location", "location":
				a.Location = sv.ParamLocation(v)
			case "Name", "name":
				a.Name = v
			case "As", "as":
				a.As = v
			default:
				return nil, invalid
			}
		}
		if !take('}') || a.Location == "" || a.Name == "" || a.As == "" {
			return nil, invalid
		}
		aliases = append(aliases, a)
	}
	if !take(']') {
		return nil, invalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid
	}
	return (*sv.HTTPProfile)(nil).WithBusinessAliases(aliases...)
}

func configureBusiness(s settings, hashes map[string]string) (*sv.HTTPProfile, *sv.HTTPBusinessModel, error) {
	var p *sv.HTTPProfile
	if s.aliases != "" {
		data, digest, err := modelFile(s.aliases)
		if err != nil {
			return nil, nil, err
		}
		p, err = businessProfile(data)
		if err != nil {
			return nil, nil, err
		}
		hashes["business_aliases"] = digest
	}
	if s.business == "" {
		return p, nil, nil
	}
	data, digest, err := modelFile(s.business)
	if err != nil {
		return nil, nil, err
	}
	m, err := sv.ParseHTTPBusinessModel(data)
	if err != nil {
		return nil, nil, err
	}
	if !m.AcceptsVocabulary(p) {
		return nil, nil, errors.New("business model vocabulary mismatch")
	}
	hashes["business"] = digest
	return p, m, nil
}

// Aggregate only the serial reference. Workers check the same masks
// during replay. No maps, formatting or hashing are added to detection.
func summarizeBusiness(rows []input) (businessReport, error) {
	gaps := map[sv.HTTPBusinessGap]string{
		sv.HTTPBusinessUnverified:        "unverified",
		sv.HTTPBusinessScanGap:           "scan",
		sv.HTTPBusinessProtocolGap:       "protocol",
		sv.HTTPBusinessDecodeGap:         "decode",
		sv.HTTPBusinessFieldGap:          "field",
		sv.HTTPBusinessContainerConflict: "container_conflict",
		sv.HTTPBusinessScopeLimit:        "scope_limit",
		sv.HTTPBusinessVariableLimit:     "variable_limit",
	}
	names := map[sv.HTTPBusinessSignals]string{
		sv.HTTPBusinessLogin:          "login",
		sv.HTTPBusinessGrant:          "grant",
		sv.HTTPBusinessSearch:         "search",
		sv.HTTPBusinessMessage:        "message",
		sv.HTTPBusinessEvent:          "event",
		sv.HTTPBusinessMetric:         "metric",
		sv.HTTPBusinessOrder:          "order",
		sv.HTTPBusinessOperation:      "operation",
		sv.HTTPBusinessSQLRead:        "sql_read",
		sv.HTTPBusinessSQLCompute:     "sql_compute",
		sv.HTTPBusinessMarkup:         "markup",
		sv.HTTPBusinessEmbeddedCode:   "embedded_code",
		sv.HTTPBusinessFilterKey:      "filter_key",
		sv.HTTPBusinessUpload:         "upload",
		sv.HTTPBusinessRPC:            "rpc",
		sv.HTTPBusinessDocument:       "document",
		sv.HTTPBusinessNamedOperation: "named_operation",
	}
	out := businessReport{
		BusinessStatuses:  make(map[string]int),
		BusinessGaps:      make(map[string]int),
		BusinessRelations: make(map[string]relationCounts),
	}
	count := func(key string, v *observation) {
		c := out.BusinessRelations[key]
		c.Records++
		if v.Alert {
			c.Alerts++
		}
		if v.Review {
			c.Reviews++
		}
		if v.businessCenter != 0 {
			c.Matched++
		}
		out.BusinessRelations[key] = c
	}
	h, rel := sha256.New(), sha256.New()
	var stamp [7]byte
	for i := range rows {
		v := &rows[i].want
		if v.businessStatus == "" {
			return businessReport{}, errors.New("missing business result")
		}
		out.BusinessStatuses[v.businessStatus]++
		for mask := sv.HTTPBusinessGap(v.businessGaps); mask != 0; mask &= mask - 1 {
			name := gaps[mask&-mask]
			if name == "" {
				return businessReport{}, errors.New("unknown business coverage gap")
			}
			out.BusinessGaps[name]++
		}
		fmt.Fprintf(h, "%s/%d/%d\n", v.businessStatus, v.businessCenter, v.businessGaps)
		binary.LittleEndian.PutUint32(stamp[:], v.businessSignals)
		binary.LittleEndian.PutUint16(stamp[4:], v.businessGaps)
		stamp[6] = 0
		if v.businessConflict {
			stamp[6] = 1
		}
		rel.Write(stamp[:])
		// Each complete observation contributes once to any, none or
		// conflict. The individual relation counts within any may overlap.
		switch {
		case v.businessGaps != 0:
			continue
		case v.businessConflict:
			count("conflict", v)
		case v.businessSignals == 0:
			count("none", v)
		default:
			count("any", v)
			for mask := sv.HTTPBusinessSignals(v.businessSignals); mask != 0; mask &= mask - 1 {
				name := names[mask&-mask]
				if name == "" {
					return businessReport{}, errors.New("unknown business signal")
				}
				count(name, v)
			}
		}
	}
	out.BusinessReference = hex.EncodeToString(h.Sum(nil))
	out.RelationReference = hex.EncodeToString(rel.Sum(nil))
	return out, nil
}
