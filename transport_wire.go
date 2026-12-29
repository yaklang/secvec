package secvec

import (
	"math"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

const (
	wpSSHBanner = iota
	wpJRMPBanner
	wpConnectBanner
)

const (
	wmRESPFrame = iota
	wmRedisCmd
	wmMySQLAuth
	wmSMBMagic
	wmLDAPAttr
)

const (
	dnsQTTunnel = iota
	dnsQTAddr
)

var (
	wireChunkSplitPlan = func() *ragel.WireBannerPlan {
		p, err := ragel.CompileWireBannerPlan(ragel.WireBannerSpec{
			Markers: []ragel.BytePattern{
				{ID: 0, Text: "transfer-encoding: chunked", FoldASCII: true},
				{ID: 0, Text: "transfer-encoding:\tchunked", FoldASCII: true},
			},
			CountedFrames: []ragel.BytePattern{
				{ID: 0, Text: "\r\n1\r\n"},
				{ID: 1, Text: "\r\n2\r\n"},
				{ID: 2, Text: "\r\n3\r\n"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	rawWireProtoBannerPlan = func() *ragel.WireBannerPlan {
		p, err := ragel.CompileWireBannerPlan(ragel.WireBannerSpec{
			Prefixes: []ragel.BytePattern{
				{ID: wpSSHBanner, Text: "SSH-2.0-"},
				{ID: wpSSHBanner, Text: "SSH-1."},
				{ID: wpJRMPBanner, Text: "JRMI"},
				{ID: wpJRMPBanner, Text: "JDWP-Handshake"},
				{ID: wpConnectBanner, Text: "connect ", FoldASCII: true},
			},
			Markers: []ragel.BytePattern{
				{ID: wmRESPFrame, Text: "\r\n$"},
				{ID: wmRedisCmd, Text: "config set dir", FoldASCII: true},
				{ID: wmRedisCmd, Text: "slaveof ", FoldASCII: true},
				{ID: wmRedisCmd, Text: "module load", FoldASCII: true},
				{ID: wmMySQLAuth, Text: "mysql_native_password", FoldASCII: true},
				{ID: wmMySQLAuth, Text: "caching_sha2_password", FoldASCII: true},
				{ID: wmSMBMagic, Bytes: []byte{0xff, 'S', 'M', 'B'}},
				{ID: wmSMBMagic, Bytes: []byte{0xfe, 'S', 'M', 'B'}},
				{ID: wmLDAPAttr, Text: "objectclass", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	wireDomainLabelPlan = ragel.CompileLabelSequencePlan(ragel.LabelSequenceSpec{Sep: '.', TrimOuter: '.'})
	dnsQTypePlan        = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: dnsQTTunnel, Text: "TXT", FoldASCII: true},
				{ID: dnsQTTunnel, Text: "NULL", FoldASCII: true},
				{ID: dnsQTTunnel, Text: "CNAME", FoldASCII: true},
				{ID: dnsQTAddr, Text: "A", FoldASCII: true},
				{ID: dnsQTAddr, Text: "AAAA", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

// TCP flag bitmask constants for WirePacket.TCPFlags.
const (
	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagPSH = 0x08
	TCPFlagACK = 0x10
	TCPFlagURG = 0x20
)

// PacketDir indicates packet direction relative to the client initiator.
type PacketDir uint8

const (
	DirClientToServer PacketDir = 0
	DirServerToClient PacketDir = 1
)

// WirePacket summarizes a single L4 segment/datagram for transport & timing analysis.
type WirePacket struct {
	Dir        PacketDir
	PayloadLen int     // L4 payload byte length (excluding IP/TCP headers)
	TCPFlags   uint8   // Bitmask of TCPFlag*
	WinSize    uint16  // Advertised TCP receive window (0 if unset/UDP)
	IATMs      float64 // Inter-arrival time in milliseconds since previous packet
	IsRetrans  bool    // True if retransmission or overlapping sequence segment
}

// TLSInfo captures optional TLS ClientHello / ServerHello / Certificate metadata.
type TLSInfo struct {
	Present          bool
	Version          uint16 // e.g. 0x0301 (TLS1.0), 0x0303 (TLS1.2), 0x0304 (TLS1.3)
	CipherCount      int    // Number of cipher suites offered
	HasWeakCipher    bool   // RC4 / NULL / EXPORT / ANON offered or selected
	ExtensionCount   int    // Number of ClientHello extensions
	HasGREASE        bool   // Browser GREASE values present
	ALPN             string // Negotiated or first offered ALPN (e.g. "h2", "http/1.1")
	SNI              string // Server Name Indication hostname
	HTTPDeclaredHost string // Optional HTTP Host header to detect SNI!=Host domain fronting
	SelfSignedOrBad  bool   // Self-signed, expired, or CN/SAN mismatch certificate
}

// DNSInfo captures optional DNS query/response telemetry for DNS tunnel / DGA detection.
type DNSInfo struct {
	QName       string // Full queried domain name, e.g. "a8f91c002b...data.evil.com"
	QType       string // e.g. "A", "AAAA", "TXT", "NULL", "CNAME", "MX"
	AnswerBytes int    // Total answer payload size
}

// SessionInfo captures multi-request session / source-IP behavior over a sliding window
// for real-time WAF & NDR attacker identification ("Who is attacking?").
type SessionInfo struct {
	DurationMs            float64   // Total connection or session observation window (ms)
	ReqCount              int       // Total requests observed in window
	UniquePathCount       int       // Distinct normalized paths requested
	Status4xxCount        int       // Count of 400/401/403/404/405/429 responses
	Status5xxCount        int       // Count of 500..599 server error responses
	PostReqCount          int       // Count of state-mutating POST/PUT/DELETE requests
	AuthFailStreak        int       // Consecutive authentication failures
	StaticAssetCount      int       // Count of static asset (.js/.css/.png) requests
	ParamMutationRate     float32   // [0..1] Rate of distinct high-entropy/symbol payload mutations on same endpoint (Fuzzing)
	DistinctAttackVectors int       // Number of distinct CWE/attack primitive families triggered by this source
	ClaimedBrowserUA      bool      // True if HTTP User-Agent claims interactive browser (Mozilla/Chrome/Safari)
	IncompleteHeaders     bool      // True if connection held open without completing HTTP headers
	RequestIATMs          []float64 // Optional inter-request intervals (ms) across session
	FollowedHiddenClue    bool      // True if client requested a path/header token revealed only in prior response
}

// WireInput provides L4 transport, packet sequence, TLS, DNS, session timing, and raw L4 stream bytes
// to populate Tier 3 ([128..255]) of a 256-dimensional PVec4x.
type WireInput struct {
	IsUDP      bool
	DstPort    uint16
	Packets    []WirePacket
	RawPayload []byte // Optional raw client->server stream prefix (for chunk-split & binary protocol magic)
	TLS        *TLSInfo
	DNS        *DNSInfo
	Session    *SessionInfo
}

// WireInputFromRawStream constructs a basic WireInput directly from raw L4 stream bytes and destination port,
// slicing the stream into synthetic chunks if no PCAP packet boundaries were recorded.
func WireInputFromRawStream(rawStream []byte, dstPort uint16, isUDP bool) *WireInput {
	w := &WireInput{
		IsUDP:      isUDP,
		DstPort:    dstPort,
		RawPayload: rawStream,
	}
	if len(rawStream) > 0 {
		// Synthesize coarse packet segments up to 1460B MSS
		const mss = 1460
		for off := 0; off < len(rawStream) && len(w.Packets) < 64; off += mss {
			rem := len(rawStream) - off
			if rem > mss {
				rem = mss
			}
			w.Packets = append(w.Packets, WirePacket{
				Dir:        DirClientToServer,
				PayloadLen: rem,
				TCPFlags:   TCPFlagPSH | TCPFlagACK,
				WinSize:    65535,
			})
		}
	}
	return w
}

// EmbedWire4x computes the full 256-dimensional PVec4x from optional HTTP rawReq/rawResp
// and optional transport/session WireInput.
//
// Strict Prefix Identity:
//   - p4x.To2x()   == EmbedHTTP2x(rawReq, rawResp, httpMeta) (bit-identical)
//   - p4x.ToPVec() == DissectHTTP(rawReq, rawResp, httpMeta).AggPayloadVec (bit-identical)
func EmbedWire4x(rawReq, rawResp []byte, httpMeta FlowMeta, wire *WireInput) PVec4x {
	if len(rawReq) == 0 && len(rawResp) == 0 && wire != nil && len(wire.RawPayload) > 0 {
		// Non-HTTP raw stream: embed RawPayload into L7 [0..87] so prefix still carries L7 morphology!
		p2 := EmbedPayload2x(wire.RawPayload)
		return Upgrade2xWithWire(p2, wire, wire.RawPayload)
	}
	fd := DissectHTTP(rawReq, rawResp, httpMeta)
	rawCombined := rawReq
	if len(rawCombined) == 0 && wire != nil {
		rawCombined = wire.RawPayload
	}
	return Upgrade2xWithWire(fd.Vec2x, wire, rawCombined)
}

// Upgrade2xWithWire extends an existing PVec2x into PVec4x using wire telemetry without mutating [0..127].
func Upgrade2xWithWire(p2x PVec2x, wire *WireInput, rawSeed []byte) PVec4x {
	var p4 PVec4x
	copy(p4[:DimPVec2x], p2x[:])

	if wire != nil {
		populateTransport64(wire, p2x, &p4)
	}

	// Sub-block 3B [192..255]: 64d High-Capacity Multi-Scale Wide Sketch
	var seedBuf [1024]byte
	seedLen := 0
	if len(rawSeed) > 0 {
		seedLen += appendCompactWireSeed(seedBuf[seedLen:], rawSeed, 640)
	}
	if wire != nil {
		if len(wire.RawPayload) > 0 && seedLen < 960 {
			seedLen += appendCompactWireSeed(seedBuf[seedLen:], wire.RawPayload, 960-seedLen)
		}
		if wire.TLS != nil && wire.TLS.SNI != "" && seedLen+len(wire.TLS.SNI) < 1020 {
			copy(seedBuf[seedLen:], wire.TLS.SNI)
			seedLen += len(wire.TLS.SNI)
		}
		if wire.DNS != nil && wire.DNS.QName != "" && seedLen+len(wire.DNS.QName) < 1020 {
			copy(seedBuf[seedLen:], wire.DNS.QName)
			seedLen += len(wire.DNS.QName)
		}
	}
	fillWideMultiScaleSketch(seedBuf[:seedLen], p4[Dim4xWideSketchStart:Dim4xWideSketchStart+Dim4xWideSketchCount])
	return p4
}

func appendCompactWireSeed(dst, src []byte, budget int) int {
	if budget <= 0 || len(src) == 0 || len(dst) == 0 {
		return 0
	}
	if budget > len(dst) {
		budget = len(dst)
	}
	writeUnesc := func(d, s []byte) (written, consumed int) {
		for consumed < len(s) && written < len(d) {
			if s[consumed] == '%' && consumed+2 < len(s) {
				if hi, ok1 := hexValByte(s[consumed+1]); ok1 {
					if lo, ok2 := hexValByte(s[consumed+2]); ok2 {
						d[written] = (hi << 4) | lo
						written++
						consumed += 3
						continue
					}
				}
			}
			d[written] = s[consumed]
			written++
			consumed++
		}
		return written, consumed
	}
	if len(src) <= budget {
		w, _ := writeUnesc(dst[:budget], src)
		return w
	}
	headB := budget / 2
	midB := budget / 4
	tailB := budget - headB - midB
	wHead, cHead := writeUnesc(dst[:headB], src)
	outPos := wHead

	midStart := (len(src) - midB) / 2
	if midStart < cHead {
		midStart = cHead
	}
	wMid, cMid := writeUnesc(dst[outPos:outPos+midB], src[midStart:])
	outPos += wMid
	midEnd := midStart + cMid

	tailStart := len(src) - tailB
	if tailStart < midEnd {
		tailStart = midEnd
	}
	if tailStart < len(src) && tailB > 0 {
		wTail, _ := writeUnesc(dst[outPos:outPos+tailB], src[tailStart:])
		outPos += wTail
	}
	return outPos
}

func hexValByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func populateTransport64(w *WireInput, p2x PVec2x, p4 *PVec4x) {
	p4[Dim4xHasTransportCtx] = 1.0
	if w.IsUDP {
		p4[Dim4xWireIsUDP] = 1.0
	}

	// ==================== 1. Packet Geometry & TCP State [130..147] ====================
	nPkt := len(w.Packets)
	var upBytes, downBytes int
	tinyFrags, fullMTU, zeroPay := 0, 0, 0
	synCnt, rstFinUrgCnt, pshCnt, retransCnt, tinyWinCnt := 0, 0, 0, 0, 0
	var sizeSum, sizeSqSum float64
	var iats []float64
	var pktRoles [64]int
	pktRoleLen := 0

	for _, pkt := range w.Packets {
		if pkt.Dir == DirClientToServer {
			upBytes += pkt.PayloadLen
		} else {
			downBytes += pkt.PayloadLen
		}
		pl := float64(pkt.PayloadLen)
		sizeSum += pl
		sizeSqSum += pl * pl

		if pkt.PayloadLen == 0 {
			zeroPay++
		} else if pkt.PayloadLen < 16 {
			tinyFrags++
		} else if pkt.PayloadLen >= 1350 {
			fullMTU++
		}

		if pkt.TCPFlags&TCPFlagSYN != 0 {
			synCnt++
		}
		if pkt.TCPFlags&(TCPFlagRST|TCPFlagURG) != 0 || (pkt.TCPFlags&(TCPFlagSYN|TCPFlagFIN) == (TCPFlagSYN | TCPFlagFIN)) {
			rstFinUrgCnt++
		}
		if pkt.TCPFlags&TCPFlagPSH != 0 {
			pshCnt++
		}
		if pkt.IsRetrans {
			retransCnt++
		}
		if !w.IsUDP && pkt.WinSize > 0 && pkt.WinSize < 256 {
			tinyWinCnt++
		} else if !w.IsUDP && pkt.TCPFlags&TCPFlagACK != 0 && pkt.WinSize == 0 && pkt.PayloadLen == 0 && nPkt > 3 {
			tinyWinCnt++
		}
		if pkt.IATMs > 0 {
			iats = append(iats, pkt.IATMs)
		}
		if pktRoleLen < len(pktRoles) {
			bucket := 0
			if pkt.PayloadLen >= 16 && pkt.PayloadLen < 256 {
				bucket = 1
			} else if pkt.PayloadLen >= 256 {
				bucket = 2
			}
			pktRoles[pktRoleLen] = int(pkt.Dir)*3 + bucket
			pktRoleLen++
		}
	}

	p4[Dim4xWirePktCountLog] = clamp01(math.Log1p(float64(nPkt)) / math.Log1p(512.0))
	p4[Dim4xWireBytesUpLog] = clamp01(math.Log1p(float64(upBytes)) / math.Log1p(262144.0))
	p4[Dim4xWireBytesDownLog] = clamp01(math.Log1p(float64(downBytes)) / math.Log1p(262144.0))
	if totB := upBytes + downBytes; totB > 0 {
		p4[Dim4xWireDirAsymmetry] = clamp01(math.Abs(float64(upBytes-downBytes)) / float64(totB))
	}

	if nPkt > 0 {
		fn := float64(nPkt)
		meanSz := sizeSum / fn
		variance := (sizeSqSum / fn) - meanSz*meanSz
		if variance < 0 {
			variance = 0
		}
		p4[Dim4xWirePktSizeMean] = clamp01(meanSz / 1500.0)
		p4[Dim4xWirePktSizeStd] = clamp01(math.Sqrt(variance) / 750.0)
		nonEmpty := nPkt - zeroPay
		if nonEmpty > 0 {
			p4[Dim4xWireTinyFragRatio] = clamp01(float64(tinyFrags) / float64(nonEmpty))
		}
		p4[Dim4xWireMTUFullRatio] = clamp01(float64(fullMTU) / fn)
		p4[Dim4xWireZeroPayloadRat] = clamp01(float64(zeroPay) / fn)
		p4[Dim4xTCPSynRatio] = clamp01(float64(synCnt) / fn * 2.0)
		p4[Dim4xTCPRstFinAnomaly] = clamp01(float64(rstFinUrgCnt) / fn * 2.5)
		p4[Dim4xTCPPshDensity] = clamp01(float64(pshCnt) / fn)
		p4[Dim4xTCPRetransRatio] = clamp01(float64(retransCnt) / fn * 3.0)
		p4[Dim4xTCPTinyWindow] = clamp01(float64(tinyWinCnt) / fn * 2.5)
	}

	// HTTP Micro-Chunk Splitting Evasion (1\r\ns\r\n1\r\ne...)
	if len(w.RawPayload) > 0 {
		p4[Dim4xWireChunkSplit] = scoreChunkSplitEvasion(w.RawPayload)
	}

	// Duration & Slowloris / Low-Bps DoS
	durMs := 0.0
	if w.Session != nil && w.Session.DurationMs > 0 {
		durMs = w.Session.DurationMs
	} else {
		for _, v := range iats {
			durMs += v
		}
	}
	if durMs > 0 {
		p4[Dim4xConnDurationLog] = clamp01(math.Log1p(durMs) / math.Log1p(120000.0))
		bps := float64(upBytes+downBytes) / (durMs / 1000.0)
		if durMs >= 5000 && bps < 64.0 {
			p4[Dim4xLowBpsAnomaly] = clamp01((64.0 - bps) / 64.0)
		}
		slowScore := 0.0
		if durMs >= 8000 && bps < 40.0 {
			slowScore += 0.55
		}
		if w.Session != nil && w.Session.IncompleteHeaders {
			slowScore += 0.45
		}
		if p4[Dim4xWireTinyFragRatio] > 0.5 && durMs >= 5000 {
			slowScore += 0.30
		}
		p4[Dim4xSlowlorisScore] = clamp01(slowScore)
	}

	// ==================== 2. TLS & SNI / DGA Analysis [148..157] ====================
	if w.TLS != nil && w.TLS.Present {
		t := w.TLS
		p4[Dim4xTLSPresent] = 1.0
		if t.Version > 0 && t.Version < 0x0303 { // < TLS 1.2
			p4[Dim4xTLSLegacyVer] = 0.95
		}
		if t.HasWeakCipher || (t.CipherCount > 0 && t.CipherCount <= 2) {
			p4[Dim4xTLSWeakCipher] = 0.85
		}
		if t.HasGREASE && t.ExtensionCount >= 8 && (t.ALPN == "h2" || t.ALPN == "http/1.1") {
			p4[Dim4xTLSBrowserJA] = 0.95
		} else if !t.HasGREASE && t.ExtensionCount <= 6 {
			p4[Dim4xTLSAutoToolJA] = 0.85
		}
		sni := strings.TrimSpace(ragel.FoldASCIIString(t.SNI, false))
		if sni == "" || isIPLiteralHost(sni) || (t.HTTPDeclaredHost != "" && !equalFoldASCIIString(stripPort(t.HTTPDeclaredHost), sni)) {
			p4[Dim4xTLSSNIMissingIP] = 0.92
		}
		if sni != "" {
			ent, dga := scoreDomainDGA(sni)
			p4[Dim4xTLSSNIEntropy] = ent
			p4[Dim4xTLSSNIDGALike] = dga
		}
		if t.SelfSignedOrBad {
			p4[Dim4xTLSCertSelfAnom] = 0.95
		}
		if t.ALPN != "" && t.ALPN != "h2" && t.ALPN != "http/1.1" && t.ALPN != "http/1.0" {
			p4[Dim4xTLSNonHTTPALPN] = 0.90
		}
	}

	// ==================== 3. Timing, C2 Beacon, Recon & AI-Agent Cadence [158..166] ====================
	timingSeries := iats
	if w.Session != nil && len(w.Session.RequestIATMs) >= 2 {
		timingSeries = w.Session.RequestIATMs
	}
	if len(timingSeries) > 0 {
		var sum, sq float64
		for _, x := range timingSeries {
			sum += x
			sq += x * x
		}
		mean := sum / float64(len(timingSeries))
		p4[Dim4xIATMeanLog] = clamp01(math.Log1p(mean) / math.Log1p(60000.0))
		if len(timingSeries) >= 3 && mean >= 500.0 {
			variance := (sq / float64(len(timingSeries))) - mean*mean
			if variance < 0 {
				variance = 0
			}
			cv := math.Sqrt(variance) / mean
			// Strict beacon (CV < 0.08) vs Jittered C2 beacon (0.04 <= CV <= 0.25, mean >= 1000ms)
			p4[Dim4xIATRegularity] = clamp01(1.0 - cv*2.5)
			if cv <= 0.25 && mean >= 1000.0 {
				p4[Dim4xIATJitterBeacon] = clamp01(1.0 - math.Abs(cv-0.10)*3.5)
			}
		}
	}

	if w.Session != nil {
		s := w.Session
		if s.DurationMs > 0 && s.ReqCount > 1 {
			rps := float64(s.ReqCount) / (s.DurationMs / 1000.0)
			p4[Dim4xSessBurstRate] = clamp01(rps / 25.0)
		}
		if s.ReqCount > 0 {
			p4[Dim4xSess4xxRatio] = clamp01(float64(s.Status4xxCount) / float64(s.ReqCount))
			p4[Dim4xSessPathDiversity] = clamp01(float64(s.UniquePathCount) / float64(s.ReqCount))
		}
		p4[Dim4xSessAuthFailStreak] = clamp01(float64(s.AuthFailStreak) / 8.0)

		// AI-Agent Think-Step Cadence: 800ms..6500ms LLM generation intervals + zero static assets + multi-step navigation
		if len(s.RequestIATMs) >= 2 && s.StaticAssetCount == 0 {
			inThinkBand := 0
			for _, dt := range s.RequestIATMs {
				if dt >= 750 && dt <= 7500 {
					inThinkBand++
				}
			}
			bandRatio := float64(inThinkBand) / float64(len(s.RequestIATMs))
			if bandRatio >= 0.5 {
				p4[Dim4xAIAgentThinkCadence] = clamp01(bandRatio * 0.95)
			}
		}
		if s.FollowedHiddenClue {
			p4[Dim4xAIAgentClueFollow] = 0.96
			if p4[Dim4xAIAgentThinkCadence] < 0.65 && s.StaticAssetCount == 0 {
				p4[Dim4xAIAgentThinkCadence] = 0.65
			}
		}
	}

	// ==================== 4. Raw L4-L7 Non-HTTP Protocols & DNS Tunnel [167..175] ====================
	if w.DNS != nil && w.DNS.QName != "" {
		p4[Dim4xDNSTunnelLike] = scoreDNSTunnel(w.DNS)
	}
	if len(w.RawPayload) > 0 {
		scoreRawWireProtocols(w.RawPayload, w.DstPort, p2x[Dim2xHasHTTPCtx] > 0.5, p4)
	}

	// ==================== 5. Real-Time WAF/NDR High-Frequency Attacker Attribution [176..183] ====================
	if w.Session != nil && w.Session.UniquePathCount <= 2 && w.Session.Status4xxCount == 0 &&
		w.Session.Status5xxCount == 0 && w.Session.PostReqCount == 0 && w.Session.DistinctAttackVectors == 0 &&
		p2x[Dim2xHTTPMaxParamAtk] < 0.25 && p2x[Dim2xHTTPScannerUA] < 0.45 &&
		!(w.Session.ClaimedBrowserUA && p4[Dim4xTLSBrowserJA] == 0) {
		p4[Dim4xIATRegularity] *= 0.25
		p4[Dim4xIATJitterBeacon] *= 0.25
		if !w.Session.FollowedHiddenClue && w.Session.UniquePathCount <= 1 {
			p4[Dim4xAIAgentThinkCadence] *= 0.20
		}
	}
	scoreHighFreqAttackerAttribution(w, &p2x, p4)

	// ==================== 6. Grey-box Packet Rhythm [184..191] ====================
	if pktRoleLen > 1 {
		var pTrans [36]int
		for i := 1; i < pktRoleLen; i++ {
			a, b := pktRoles[i-1]%6, pktRoles[i]%6
			pTrans[a*6+b]++
		}
		inv := 1.0 / float64(pktRoleLen-1)
		for k := 0; k < Dim4xPktRhythmCount; k++ {
			var acc float64
			for t := 0; t < 36; t++ {
				sign := 1.0
				if ((k*53 + t*89 + 7) & 2) != 0 {
					sign = -1.0
				}
				acc += sign * float64(pTrans[t]) * inv
			}
			p4[Dim4xPktRhythmStart+k] = float32(math.Max(-1, math.Min(1, acc*1.7)))
		}
	}
}

func scoreChunkSplitEvasion(raw []byte) float32 {
	f := wireChunkSplitPlan.Evaluate(raw, 1024)
	score := 0.0
	if f.MarkerMask != 0 {
		score += 0.30
	}
	if f.FrameCount >= 2 {
		score += 0.40 + float64(f.FrameCount)*0.12
	}
	return clamp01(score)
}

func scoreHighFreqAttackerAttribution(w *WireInput, p2x *PVec2x, p4 *PVec4x) {
	rps := 0.0
	err5xxRat := 0.0
	if w.Session != nil {
		s := w.Session
		if s.DurationMs > 0 && s.ReqCount > 0 {
			rps = float64(s.ReqCount) / (s.DurationMs / 1000.0)
			p4[Dim4xSessQPSLog] = clamp01(math.Log1p(rps) / math.Log1p(500.0))
		}
		if s.ReqCount > 0 {
			err5xxRat = float64(s.Status5xxCount) / float64(s.ReqCount)
			p4[Dim4xSessPostMutationRat] = clamp01(float64(s.PostReqCount) / float64(s.ReqCount))
		}
		fuzz := float64(s.ParamMutationRate)
		if fuzz == 0 && rps >= 12.0 && s.UniquePathCount <= 3 && p2x[Dim2xHTTPMaxParamAtk] >= 0.35 {
			fuzz = math.Min(1.0, rps/40.0)
		}
		p4[Dim4xSessParamFuzzRate] = clamp01(fuzz)
		p4[Dim4xSessMultiVectorAtk] = clamp01(float64(s.DistinctAttackVectors) / 3.0)

		// Error storm distinguishes 200-OK SPA static asset bursts (err=0) from high-QPS 4xx/5xx scanning & brute-force
		err5xxWeight := 1.5
		pure5xxOutage := p4[Dim4xSess4xxRatio] < 0.05 && s.DistinctAttackVectors == 0 && p2x[Dim2xHTTPMaxParamAtk] < 0.25 &&
			p2x[Dim2xHTTPScannerUA] < 0.45 && s.AuthFailStreak == 0 && s.ParamMutationRate < 0.15
		if pure5xxOutage {
			err5xxWeight = 0.25
		}
		errRate := float64(p4[Dim4xSess4xxRatio]) + err5xxWeight*err5xxRat
		storm := clamp01((rps / 15.0) * errRate)
		if pure5xxOutage && storm > 0.22 {
			storm = 0.22
		}
		p4[Dim4xSessErrorStorm] = storm

		claimedBrowser := s.ClaimedBrowserUA || p2x[Dim2xHTTPBrowserUA] >= 0.50
		if claimedBrowser && (p4[Dim4xTLSAutoToolJA] >= 0.70 || (s.ReqCount >= 12 && s.StaticAssetCount == 0 && p4[Dim4xTLSBrowserJA] == 0)) {
			p4[Dim4xSessUAJAMismatch] = 0.95
		}
	} else if p2x[Dim2xHTTPBrowserUA] >= 0.50 && p4[Dim4xTLSAutoToolJA] >= 0.70 {
		p4[Dim4xSessUAJAMismatch] = 0.95
	}

	// NDR outbound / sustained high-entropy exfiltration or encrypted WebShell channel
	exfil := math.Max(float64(p2x[Dim2xHTTPWebShellInteract]), float64(p2x[Dim2xHTTPRespAmpDump])*float64(p2x[Dim2xHTTPCoupling]))
	if p4[Dim4xWireMTUFullRatio] >= 0.6 && p4[Dim4xWireRawEntropy] >= 0.6 {
		exfil = math.Max(exfil, 0.85)
	}
	p4[Dim4xSessEgressExfil] = clamp01(exfil)

	// Real-time composite attacker score ("Who is attacking?")
	l7Hit := math.Max(float64(p2x[Dim2xHTTPMaxParamAtk]), float64(p2x[Dim2xMultiPrimConfirm]))
	l7Hit = math.Max(l7Hit, math.Max(float64(p2x[Dim2xHTTPWAFBypassHdr]), float64(p2x[Dim2xHTTPCoupling])))
	hfHit := math.Max(
		math.Max(float64(p4[Dim4xSessParamFuzzRate]), float64(p4[Dim4xSessMultiVectorAtk])),
		math.Max(float64(p4[Dim4xSessErrorStorm]), float64(p4[Dim4xSessUAJAMismatch])*0.85),
	)
	wireThreat := math.Max(
		math.Max(float64(p4[Dim4xDNSTunnelLike]), float64(p4[Dim4xIATJitterBeacon])),
		math.Max(float64(p4[Dim4xWireChunkSplit]), float64(p4[Dim4xSlowlorisScore])),
	)
	wireThreat = math.Max(wireThreat, math.Max(float64(p4[Dim4xProtoRedisRESP]), float64(p4[Dim4xProtoJRMPJDWP])))
	comp := math.Max(math.Max(l7Hit, hfHit), wireThreat)
	if l7Hit >= 0.45 && hfHit >= 0.45 {
		comp = math.Min(1.0, comp+0.20)
	}
	p4[Dim4xAttackerScore] = clamp01(comp)
}

func isIPLiteralHost(h string) bool {
	return ragel.IsIPv4OrIPv6Literal(h)
}

func stripPort(hostport string) string {
	if idx := strings.IndexByte(hostport, ':'); idx >= 0 {
		return hostport[:idx]
	}
	return hostport
}

func scoreDomainDGA(fqdn string) (entropyScore, dgaScore float32) {
	trimmed := strings.Trim(fqdn, ".")
	if trimmed == "" {
		return 0, 0
	}
	var first, prev, secondLast string
	labelCount := 0
	wireDomainLabelPlan.ForEachString(trimmed, func(idx int, lbl string, isLast bool) bool {
		if idx == 0 {
			first = lbl
		}
		if isLast && idx >= 1 {
			secondLast = prev
		}
		prev = lbl
		labelCount++
		return true
	})
	if labelCount == 0 {
		return 0, 0
	}
	// Pick longest non-TLD label (e.g. SLD or subdomain)
	target := first
	if labelCount >= 2 && len(secondLast) > len(target) {
		target = secondLast
	}
	n := len(target)
	if n == 0 {
		return 0, 0
	}
	var f [256]uint16
	digits, consonants, maxConsRun, curCons := 0, 0, 0, 0
	for i := 0; i < n; i++ {
		b := target[i]
		f[b]++
		if b >= '0' && b <= '9' {
			digits++
			curCons = 0
		} else if b >= 'a' && b <= 'z' {
			if b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u' {
				curCons = 0
			} else {
				consonants++
				curCons++
				if curCons > maxConsRun {
					maxConsRun = curCons
				}
			}
		}
	}
	h := shannonEntropy(&f, n)
	entropyScore = clamp01(h / 5.0)

	dga := 0.0
	if n >= 12 {
		dga += 0.30
	}
	if n >= 18 {
		dga += 0.25
	}
	if maxConsRun >= 4 {
		dga += 0.30
	}
	if digits >= 2 && consonants >= 4 {
		dga += 0.25
	}
	if h >= 3.5 {
		dga += 0.25
	}
	return entropyScore, clamp01(dga)
}

func equalFoldASCIIString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func scoreDNSTunnel(d *DNSInfo) float32 {
	q := strings.Trim(d.QName, ".")
	if q == "" {
		return 0
	}
	st := wireDomainLabelPlan.InspectString(q)
	subLen := 0
	var f [256]uint16
	if st.Count > 2 {
		limit := st.Count - 2
		wireDomainLabelPlan.ForEachString(q, func(idx int, lbl string, _ bool) bool {
			if idx >= limit {
				return false
			}
			subLen += len(lbl)
			for i := 0; i < len(lbl); i++ {
				f[asciiLowerLUT[lbl[i]]]++
			}
			return true
		})
	}
	score := 0.0
	if subLen >= 24 {
		score += 0.45
	}
	if subLen >= 48 {
		score += 0.25
	}
	if subLen > 0 && shannonEntropy(&f, subLen) >= 3.6 {
		score += 0.30
	}
	qtMask := dnsQTypePlan.MatchExactString(d.QType)
	if qtMask&(1<<dnsQTTunnel) != 0 {
		score += 0.20
	}
	if d.AnswerBytes >= 256 {
		score += 0.15
	}
	res := clamp01(score)
	if (d.QType == "" || qtMask&(1<<dnsQTAddr) != 0) && subLen < 42 && d.AnswerBytes < 160 && res > 0.25 {
		res = 0.25
	}
	return res
}

func scoreRawWireProtocols(raw []byte, dstPort uint16, isHTTP bool, p4 *PVec4x) {
	sample := raw
	if len(sample) > 512 {
		sample = sample[:512]
	}
	var f [256]uint16
	for _, b := range sample {
		f[b]++
	}
	h := shannonEntropy(&f, len(sample))
	if h >= 6.8 && p4[Dim4xTLSPresent] == 0 {
		p4[Dim4xWireRawEntropy] = clamp01((h - 5.5) / 2.5)
	}

	wire := rawWireProtoBannerPlan.Evaluate(sample, 0)
	detectedPort := uint16(0)
	// SSH: "SSH-2.0-" or "SSH-1.99-"
	if wire.PrefixMask&(1<<wpSSHBanner) != 0 {
		p4[Dim4xProtoSSHBanner] = 1.0
		detectedPort = 22
	}
	// Redis RESP: "*2\r\n$" / "*3\r\n$" or inline CONFIG SET / SLAVEOF / AUTH
	if (sample[0] == '*' && wire.MarkerMask&(1<<wmRESPFrame) != 0) || wire.MarkerMask&(1<<wmRedisCmd) != 0 {
		p4[Dim4xProtoRedisRESP] = 0.98
		detectedPort = 6379
	}
	// MySQL Greeting / Command packet (3-byte len + seq + protocol 0x0a or command)
	if len(sample) >= 8 && (wire.MarkerMask&(1<<wmMySQLAuth) != 0 || (sample[3] == 0x00 && sample[4] == 0x0a)) {
		p4[Dim4xProtoMySQLWire] = 0.95
		detectedPort = 3306
	}
	// SMB (\xffSMB / \xfeSMB), RDP TPKT (\x03\x00), or LDAP BER (\x30...)
	if wire.MarkerMask&(1<<wmSMBMagic) != 0 ||
		(len(sample) >= 4 && sample[0] == 0x03 && sample[1] == 0x00 && dstPort == 3389) ||
		(len(sample) >= 6 && sample[0] == 0x30 && (dstPort == 389 || wire.MarkerMask&(1<<wmLDAPAttr) != 0)) {
		p4[Dim4xProtoSMBRDPLDAP] = 0.95
		detectedPort = 445
	}
	// Java RMI/JRMP ("JRMI\x00\x02K"), JDWP ("JDWP-Handshake"), Dubbo ("\xda\xbb")
	if wire.PrefixMask&(1<<wpJRMPBanner) != 0 ||
		(len(sample) >= 2 && sample[0] == 0xda && sample[1] == 0xbb) {
		p4[Dim4xProtoJRMPJDWP] = 1.0
		detectedPort = 1099
	}
	// SOCKS4/5 ("\x05\x01\x00", "\x05\x02\x00\x02", "\x04\x01") or HTTP CONNECT proxy
	if (len(sample) >= 3 && sample[0] == 0x05 && (sample[1] == 0x01 || sample[1] == 0x02) && sample[2] == 0x00) ||
		wire.PrefixMask&(1<<wpConnectBanner) != 0 {
		p4[Dim4xProtoSOCKSTunnel] = 0.95
		detectedPort = 1080
	}

	// Port mismatch check (e.g. non-HTTP binary protocol running over 80/443/8080)
	if detectedPort != 0 && dstPort != 0 && dstPort != detectedPort {
		if dstPort == 80 || dstPort == 443 || dstPort == 8080 || dstPort == 8443 {
			p4[Dim4xProtoPortMismatch] = 1.0
		} else {
			p4[Dim4xProtoPortMismatch] = 0.70
		}
	} else if isHTTP && (dstPort == 22 || dstPort == 3306 || dstPort == 6379) {
		p4[Dim4xProtoPortMismatch] = 0.80
	}
}

func fillWideMultiScaleSketch(buf []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	if len(buf) == 0 {
		return
	}
	addBucket := func(h uint64, weight float32) {
		h ^= h >> 30
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		b := int(h & 63)
		if (h>>9)&1 == 0 {
			dst[b] += weight
		} else {
			dst[b] -= weight
		}
	}
	for i := 0; i < len(buf); i++ {
		c0 := uint64(toLowerASCII(buf[i]))
		if i+1 < len(buf) {
			c1 := uint64(toLowerASCII(buf[i+1]))
			addBucket((c0<<8)|c1|0x20000, 0.6)
		}
		if i+2 < len(buf) {
			c1 := uint64(toLowerASCII(buf[i+1]))
			c2 := uint64(toLowerASCII(buf[i+2]))
			addBucket((c0<<16)|(c1<<8)|c2|0x3000000, 1.0)
			// 1-skip bigram (captures obfuscated / interleaved tokens)
			addBucket((c0<<8)|c2|0x50000, 0.7)
		}
		if i+4 < len(buf) {
			g5 := c0<<32 | uint64(toLowerASCII(buf[i+1]))<<24 | uint64(toLowerASCII(buf[i+2]))<<16 |
				uint64(toLowerASCII(buf[i+3]))<<8 | uint64(toLowerASCII(buf[i+4]))
			addBucket(g5^0x55aa55aa, 0.85)
		}
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}
