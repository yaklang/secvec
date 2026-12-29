//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"
)

func formPart(field, extra string, value []byte) []byte {
	var b bytes.Buffer
	b.WriteString("--ExampleX\r\nContent-Disposition: form-data; name=\"")
	b.WriteString(field)
	b.WriteString("\"" + extra + "\r\n\r\n")
	b.Write(value)
	b.WriteString("\r\n")
	return b.Bytes()
}

func formBody(parts ...[]byte) []byte {
	return append(bytes.Join(parts, nil), []byte("--ExampleX--\r\n")...)
}

func FuzzHTTPMIMEFraming(f *testing.F) {
	f.Add([]byte("multipart/form-data; boundary=ExampleX"), formBody(formPart("document", "", bytes.Repeat([]byte("q"), 300))))
	f.Add([]byte("multipart/form-data; boundary=ExampleX"), formBody(formPart("x", "", []byte("a"))))
	f.Add([]byte("multipart/form-data; boundary=\"a;b\""), []byte("--a;b\nContent-Disposition: form-data; name=\"k\"\n\nv\n--a;b--"))
	f.Add([]byte("multipart/form-data"), []byte("--x\r\n"))
	f.Fuzz(func(t *testing.T, ct, body []byte) {
		budget := httpRegionBudget{screen: true, decodeBytes: 128, maxBytes: 150, maxFields: 16}
		pb := httpParamBatch{regions: &budget, views: &httpParamViews{}}
		pb.init()
		if len(body)&1 == 0 {
			budget.bulkLimit = 512
			pb.admitBulkBody(len(body), false)
		}
		defer func() {
			if pb.wire.scratch != nil {
				pb.wire.scratch.Close()
			}
		}()
		var sketch httpTokenSketch
		dissectMultipartBody2x(body, ct, &pb, &sketch, 16)
		if budget.used > budget.maxBytes || budget.maxBytes > 512 || budget.decodeBytes != 128 || len(pb.slots) > budget.maxFields ||
			len(pb.slots) != len(pb.rawSlices) || len(pb.views.fields) != len(pb.slots) ||
			pb.stats.Incomplete != (pb.stats.Issues != 0) || pb.stats.MediaBytes > budget.decodeBytes {
			t.Fatal("multipart accounting", pb.stats)
		}
	})
}
