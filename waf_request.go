package secvec

import (
	"bytes"
	"errors"
	"strings"
)

// EmbedWAFRequest4x embeds the request fields available to an ingress WAF before
// a response exists. Host names, client IDs, multipart boundaries and HTTP
// versions are excluded from this view. Body and query bytes remain in order.
// The first 128 coordinates form a request vector. Transport coordinates are
// zero until observed independently; the final 64 are the request byte sketch.
func EmbedWAFRequest4x(method, target, contentType string, body []byte) (PVec4x, error) {
	raw, err := canonicalWAFRequest(method, target, contentType, body)
	if err != nil {
		return PVec4x{}, err
	}
	return EmbedWire4x(raw, nil, FlowMeta{}, nil), nil
}

// EmbedWAFRequest2x produces exactly the first 128 coordinates of EmbedWAFRequest4x
// and skips computing the 64 wide sketch coordinates unused by a 64d or 128d model.
func EmbedWAFRequest2x(method, target, contentType string, body []byte) (PVec2x, error) {
	raw, err := canonicalWAFRequest(method, target, contentType, body)
	if err != nil {
		return PVec2x{}, err
	}
	return EmbedRequest2x(raw), nil
}

func canonicalWAFRequest(method, target, contentType string, body []byte) ([]byte, error) {
	target, media, err := wafRequestFields(method, target, contentType)
	if err != nil {
		return nil, err
	}
	return wafRequestBytes(method, target, media, body), nil
}

func wafRequestFields(method, target, contentType string) (string, string, error) {
	if method == "" || target == "" || strings.ContainsAny(target, "\r\n") {
		return "", "", errors.New("secvec: invalid WAF request method or target")
	}
	// HTTP methods are case-sensitive tokens. Keep extension methods intact.
	for i := 0; i < len(method); i++ {
		c := method[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return "", "", errors.New("secvec: invalid HTTP method token")
		}
	}
	if scheme, rest, ok := strings.Cut(target, "://"); ok && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		switch i := strings.IndexAny(rest, "/?"); {
		case i < 0:
			target = "/"
		case rest[i] == '?':
			target = "/" + rest[i:]
		default:
			target = rest[i:]
		}
	}
	if strings.ContainsAny(contentType, "\r\n") {
		return "", "", errors.New("secvec: invalid content type")
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if !validWAFMediaType(mediaType) {
		mediaType = ""
	}
	return target, mediaType, nil
}

// Use the same normalized media type alphabet as the offline request view.
func validWAFMediaType(s string) bool {
	if len(s) == 0 || len(s) > 160 {
		return false
	}
	slash := strings.IndexByte(s, '/')
	if slash <= 0 || slash == len(s)-1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i != slash && !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$&^_.+-", c) >= 0) {
			return false
		}
	}
	return true
}

func wafRequestBytes(method, target, mediaType string, body []byte) []byte {
	var raw bytes.Buffer
	raw.Grow(len(method) + len(target) + len(mediaType) + len(body) + 48)
	raw.WriteString(method)
	raw.WriteByte(' ')
	raw.WriteString(target)
	raw.WriteString(" HTTP/1.1\r\n")
	if mediaType != "" {
		raw.WriteString("Content-Type: ")
		raw.WriteString(mediaType)
		raw.WriteString("\r\n")
	}
	raw.WriteString("\r\n")
	raw.Write(body)
	return raw.Bytes()
}
