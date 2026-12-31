//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestCommittedPartChildIsolation(t *testing.T) {
	type event struct {
		role     ragel.Role
		key, val string
		scope    ragel.Scope
		origin   ragel.ExtentOrigin
	}
	var session FieldSession
	for _, width := range []int{70, 71, 192, 512, 513, 13} {
		mark := strings.Repeat("z", width)
		data := "--" + mark + "\r\nContent-Type: application/json; charset=utf-8\r\nContent-Disposition: form-data; name=\"info\"\r\n\r\n{\"opt\":{\"k\":\"k1\"},\"k\":\"k2\"}\r\n--" + mark + "\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a;b.txt\"\r\nContent-Type: text/plain\r\n\r\nline1\r\nline2\r\n--" + mark + "--\r\n"
		raw := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Length: %d\r\nContent-Type: multipart/form-data; boundary=%s\r\n\r\n%s", len(data), mark, data))
		var first []event
		for _, step := range []int{len(raw), 1, 11, 64} {
			var events []event
			err := session.ResetHTTP(plans.FlowRequest, 0, func(f FieldResult) {
				switch f.Role {
				case plans.JSONString, plans.PartFilename, plans.PartFileData:
				default:
					return
				}
				if f.KeyEnd < f.KeyStart || f.KeyStart < 0 || f.KeyEnd > f.Facts.RawStart || f.Facts.RawEnd > len(raw) || !f.Signals.Key.Spelling.Present {
					t.Fatalf("invalid part key %d..%d role=%d", f.KeyStart, f.KeyEnd, f.Role)
				}
				events = append(events, event{f.Role, string(raw[f.KeyStart:f.KeyEnd]), string(raw[f.Facts.RawStart:f.Facts.RawEnd]), f.Identity.Scope, f.Identity.Origin})
			})
			if err != nil {
				t.Fatal(err)
			}
			for k := 0; k < len(raw); k += step {
				l := min(len(raw), k+step)
				if n, e := session.Feed(raw[k:l], l == len(raw)); n != l-k || e != nil {
					t.Fatalf("feed %d/%d %v", n, l-k, e)
				}
			}
			d := session.session.cursor.Delimiter()
			if width > 512 {
				if d.Status&ragel.Overflow == 0 || d.Closed || len(events) != 0 {
					t.Fatalf("overflow accepted: %+v", d)
				}
				continue
			}
			if !d.Closed || d.Sections != 2 || (d.Status != 0) != (width > 70) || len(events) != 4 {
				t.Fatalf("width=%d step=%d events=%d delimiter=%+v", width, step, len(events), d)
			}
			if events[0].scope.Parent != events[1].scope.ID || events[1].scope.Parent == events[2].scope.ID || events[2].scope != events[3].scope || events[3].scope.Tag != plans.MultipartScope {
				t.Fatalf("scope ownership %+v", events)
			}
			for j, x := range []string{"k:k1", "k:k2", "doc:a;b.txt", "doc:line1\r\nline2"} {
				if events[j].key+":"+events[j].val != x || events[j].origin != ragel.PhysicalOrigin {
					t.Fatalf("event %d %+v", j, events[j])
				}
			}
			if first == nil {
				first = events
			} else if !reflect.DeepEqual(first, events) {
				t.Fatal("splitting changed member identity")
			}
		}
		if !bytes.Equal(raw[len(raw)-4:], []byte("--\r\n")) {
			t.Fatal("input modified")
		}
	}
}
