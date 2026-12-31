package secvec

import (
	"strings"
	"testing"
)

func TestCSVUnicodeCells(t *testing.T) {
	csv := contractCSV(t)
	for _, nl := range []string{"\n", "\r\n"} {
		head := "批次,城市" + nl
		for _, row := range []string{"一,北京", "B2,\"서울,경기\"", "Σ,\"西" + nl + "南\"", "2,Åbo"} {
			if !csv([]byte(head + row)) {
				t.Errorf("rejected label %q", row)
			}
		}
		for _, row := range []string{"1,=A1", "1,\"+3\"", "1,@x", "1,\u202eab", "1,\xff", "1,甲:乙", "1,\"甲" + nl + "=1\"", "1,乙,丙", "1,-值", "1,\u0000a"} {
			if csv([]byte(head + row)) {
				t.Errorf("accepted cell %q", row)
			}
		}
	}
}

func TestFileRecordBounds(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, nl := range []string{"\n", "\r\n"} {
		const jsonHead = "filename=shipments.json"
		header := jsonHead + nl + "Content-Type: application/json" + nl + nl
		valid := header + `{"region":"西部","stock":[{"id":3,"price":9.75},{"id":6,"price":0}]}`
		for _, v := range []string{valid,
			"filename=概况.txt" + nl + "content-type: text/plain" + nl + nl + "月度 统计",
			"filename=sum.csv" + nl + "Content-Type: text/csv" + nl + nl + "区域,件数" + nl + "华南,30",
			"filename=report.pdf" + nl + "Content-Type: application/pdf" + nl + nl + "%PDF-1.4" + nl + "Transit statistics",
		} {
			if roles := readContractDocument(t, []byte(v)); !roles.Explains(ClassCRLF) || roles.Explains(ClassXSS) {
				t.Errorf("wrong family or structure %q", v)
			}
		}
		if result, err := model.DetectPayload([]byte(valid)); err != nil || result.Alert || result.Review {
			t.Errorf("record alert %t review %t err %v", result.Alert, result.Review, err)
		}
		for _, invalid := range []string{
			"prefix" + valid, valid + valid, valid[:len(valid)-1],
			strings.Replace(valid, "shipments", "../shipments", 1),
			strings.Replace(valid, ".json", ".bin.json", 1),
			strings.Replace(valid, ".json", ".txt", 1),
			strings.Replace(valid, nl+nl, nl+"X-Extra: 1"+nl+nl, 1),
			strings.Replace(valid, nl+nl, nl+"\r"+nl, 1),
			header + `{"item":"one","ITEM":"two"}`, header + `{"n":01}`, header + `{"n":0.}`,
			header + `{"n":true}{}`, header + `{"x":{"role":"viewer"}}`, header + `{"script":"note"}`,
			header + `{"constructor":"label"}`, header + `{"label":"a/b"}`, header + `{"label":"a&b"}`,
			header + `{"label":"\u4e2d"}`, header + `{"label":"` + "\xc0" + `"}`,
		} {
			if readContractDocument(t, []byte(invalid)).FileRecord {
				t.Errorf("accepted invalid %q", invalid)
			}
		}
	}
}
