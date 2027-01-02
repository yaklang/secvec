//go:build secvec_accuracy_wip

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Independent whole-transaction references from 94ab1ff/1436989. Neither the
// public scalar embedding nor the current parameter vectors define these rows.
func TestHTTPAssignmentOwnership(t *testing.T) {
	cases := []string{
		"page%20label=12&plain=blue",
		"tag%2Froot=orange&tag%2Froot=&plain=5",
		"a%2Bb=12+34&plain=&flag&score=1.25",
		"name%2Fkey=orange%26blue&next=0&name%2Fkey=2",
		"page%2Fnumber=1&name%2Fkey=a=b&plain=95",
		strings.Repeat("k", 64) + "%3D=abc&plain=4",
		strings.Repeat("m", 65) + "%2F=green+apple&memo=7",
		strings.Repeat("item=23&", 160) + "tag%2Fpath=orange&plain=6",
		"plain=two&other=235&again=42",
		"flag%2Fvalue&bare&=a=b&end=",
		"tag%2Bcolor=123&tag%2Bcolor=456",
	}
	want := [][]string{
		{
			"3770a455fbc802af667efc7a2c62236dbce06a9ae0266f35ea2ca417996581fa",
			"73436eeb10b3cdbf25fa434987641aeaa13965ee73d8bda809d60818bca23f4a",
			"bd436b5676814ab976a7dba173ac501507a998d7fb3fecd8f9dd1ed54f28e0f5",
			"e3aaee649005a6956d49614223c357aab25d2dba5d1c6879dae143c80790b0b5",
			"907c7e38c7c9676ef34e8e00d4e00dfd4d79ac2438d75143017d422689a00ff6",
			"d97d7ef983f4a05cab6d292ed15ce212d5115d4aac95fc491eb260b42b60d0ab",
			"c00eb09d28a98ac4e833b2eb1fe0e4451183c2b9cc8d0559b5d8a80c113d6f40",
			"54498223b17c2fbef154f8a14c9d2fd49e8bc75550f4ff9589868c49f90afcee",
			"071cff5a91a2b1ae6fd7fd3fcb1a672427439e92e6562fce488c9b0fe2e1f796",
			"8a95b31f682ffe04f28de40bf3b484e6c5868e472ebf58b1d83089a7c9f1cb8d",
			"35ffeb839daa107a9f26c1c53754ee6764a7542af1c3f918a9ba80783a9d33f9",
		},
		{
			"1f7eb8ca1dbe4d3521ef128da9dc7955a683549af875fbd84fd7adbedbd5136e",
			"e0c5a75e1e347056b113d8a53b52dae8de98bdd3fc110e4ce54fe082f4ea6e99",
			"2121c7844bfca5cf9fdff58368bd322c5fe5758b3d295a9bdb893af98d950c75",
			"08d2dfe12d6d51ea31a47a165addcd9301143296303767b8b63e1a435c27eab5",
			"c6971169c2dea50feee6463b844871bab5ce51cf885ec2954bb67f6c2782a366",
			"9dce24100ec5e2a5a3e47446f0731104f2b777871aa36e8c35a23857989f31bc",
			"ee5e0b5fd06b08b9ba38c0c8e95b572fabb9bf58a43d77d79f24429bd77a02cc",
			"471870ebc04dd1d9c26c732476b83f98063c90a35d30176a7b658f0f8215b7b2",
			"425978f76a46d08d07280ab8063742bad0b73e3c6e57e7e5b5fc7bdd5e4af25f",
			"9f13321aea3d0b1a8dc3b59dce503f1c10b58f5548f17c076799c5c335dee88a",
			"08adbb07ff067666ec82a19b37316e2180263a58adcd72617efb7a959e72af3a",
		},
	}
	var ws sv.FlowWorkspace
	for r := 0; r < 2; r++ {
		for side := 0; side < 2; side++ {
			for step := range cases {
				i := step
				if r == 1 {
					i = len(cases) - 1 - step
				}
				payload := cases[i]
				req := "GET /items?" + payload + " HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
				if side != 0 {
					req = "POST /items HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(payload)) + "\r\n\r\n" + payload
				}
				var raw = [512]byte{}
				msg := sv.DissectHTTPInto([]byte(req), nil, &ws)
				for j, x := range msg.Vec2x {
					binary.LittleEndian.PutUint32(raw[4*j:], math.Float32bits(x))
				}
				got := fmt.Sprintf("%x", sha256.Sum256(raw[:]))
				if got != want[side][i] {
					t.Errorf("side=%d case=%d reverse=%d incorrect transaction vector", side, i, r)
				}
				if i == 0 || i == 10 {
					for j, f := range msg.Params {
						ref := sv.EmbedPayload2xString(f.Value)
						for d := 0; d < sv.Dim2xHasHTTPCtx; d++ {
							if math.Float32bits(ref[d]) != math.Float32bits(f.Vec2x[d]) {
								t.Errorf("side=%d case=%d slot=%d leaked pair into value coordinate %d", side, i, j, d)
								break
							}
						}
					}
				}
			}
		}
	}
}
