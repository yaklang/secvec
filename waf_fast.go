package secvec

import "strings"

// DimFastWAFRequest is the width of the separate low-latency ingress view.
const DimFastWAFRequest = 80

// EmbedFastWAFRequest uses the 64 wide-sketch coordinates of EmbedWAFRequest4x
// and 16 directly observed request coordinates. It avoids HTTP parameter dissection.
func EmbedFastWAFRequest(method, target, contentType string, body []byte) ([DimFastWAFRequest]float32, error) {
	var v [DimFastWAFRequest]float32
	target, media, err := wafRequestFields(method, target, contentType)
	if err != nil {
		return v, err
	}
	return fastWAFVector(method, target, media, body, wafRequestBytes(method, target, media, body)), nil
}

func fastWAFVector(method, target, media string, body, raw []byte) [DimFastWAFRequest]float32 {
	var v [DimFastWAFRequest]float32
	var seed [640]byte
	n := appendCompactWireSeed(seed[:], raw, len(seed))
	fillWideMultiScaleSketch(seed[:n], v[:64])
	switch method {
	case "GET":
		v[64] = 1
	case "POST":
		v[65] = 1
	case "PUT":
		v[66] = 1
	case "PATCH":
		v[67] = 1
	case "DELETE":
		v[68] = 1
	default:
		v[69] = 1
	}
	switch {
	case media == "":
		v[70] = 1
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		v[71] = 1
	case media == "application/x-www-form-urlencoded":
		v[72] = 1
	case strings.HasPrefix(media, "multipart/"):
		v[73] = 1
	case strings.HasPrefix(media, "text/"):
		v[74] = 1
	default:
		v[75] = 1
	}
	v[76] = float32(min(len(target), 65536)) / 65536
	v[77] = float32(min(len(body), 1<<20)) / (1 << 20)
	if _, query, ok := strings.Cut(target, "?"); ok && len(query) > 0 {
		v[78] = float32(min(strings.Count(query, "&")+1, 255)) / 256
		v[79] = 1
	}
	return v
}
