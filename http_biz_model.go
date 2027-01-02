package secvec

import (
	_ "embed"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"math/bits"
	"sync"
)

// BizVecWords and BizVecDim define the 6144-dimensional single-pass binary
// feature vector layout accumulated during wire HTTP / exchange / access-log
// streaming without retaining or rescanning input bytes.
const (
	BizVecWords = 96
	BizVecDim   = BizVecWords * 64 // 6144 dimensions

	bizModelMagic      = "SVBIZ001"
	bizModelLogitScale = 1024.0
	bizModelDomCount   = 11 // index 0 = none, 1..10 = concrete business domains
	bizModelActCount   = 41 // 41 concrete business actions partitioned by domain
	bizModelMaxDomActs = 9  // maximum actions in any single domain (payment = 9)
)

// HTTPBizVector holds the 6144 single-pass binary feature indicators extracted
// from protocol framing, compiled 128-bit morpheme DFAs, value shapes, response
// schema, channel-separated subword hashing, and cross-channel interactions.
type HTTPBizVector [BizVecWords]uint64

// Set activates feature coordinate dim (0 <= dim < BizVecDim).
func (v *HTTPBizVector) Set(dim int) {
	if uint(dim) < BizVecDim {
		v[uint(dim)>>6] |= uint64(1) << (uint(dim) & 63)
	}
}

// Bit reports whether feature coordinate dim is active.
func (v *HTTPBizVector) Bit(dim int) bool {
	if uint(dim) >= BizVecDim {
		return false
	}
	return (v[uint(dim)>>6]>>(uint(dim)&63))&1 != 0
}

// ActiveCount returns the number of non-zero coordinates in v.
func (v *HTTPBizVector) ActiveCount() int {
	n := 0
	for i := range v {
		n += bits.OnesCount64(v[i])
	}
	return n
}

// Canonical domain ordering in SVBIZ001 (0 = none, 1..10 = business domains).
var bizModelDomains = [bizModelDomCount]HTTPBizDomain{
	BizDomainUnknown,        // 0: none / abstain
	BizDomainPayment,        // 1
	BizDomainIAM,            // 2
	BizDomainCommerce,       // 3
	BizDomainAccount,        // 4
	BizDomainAIService,      // 5
	BizDomainDataFile,       // 6
	BizDomainContent,        // 7
	BizDomainAdminOps,       // 8
	BizDomainIntegration,    // 9
	BizDomainWorkflowCollab, // 10
}

type bizActionMeta struct {
	domainIdx   uint8
	action      HTTPBizAction
	cnName      string
	criticality uint8
}

// Canonical 41 concrete actions grouped contiguously by domainIdx (1..10).
var bizModelActions = [bizModelActCount]bizActionMeta{
	// Domain 1: payment (0..8, count=9)
	{1, BizActPayCreate, "支付系统·收银下单/扣款", 4},
	{1, BizActPayCallback, "支付系统·异步回调验签", 4},
	{1, BizActRefund, "支付系统·退款/冲正", 4},
	{1, BizActWithdrawTransfer, "支付系统·提现/转账代付", 4},
	{1, BizActCardBindVerify, "支付系统·绑卡/四要素鉴权", 4},
	{1, BizActBillQuery, "支付系统·账单/流水查询", 3},
	{1, BizActInvoiceIssue, "支付系统·电子发票开具", 3},
	{1, BizActTradeOrder, "支付金融·证券与撮合交易委托", 4},
	{1, BizActSubscriptionAutodebit, "支付金融·签约代扣/订阅计费", 4},

	// Domain 2: iam (9..15, count=7)
	{2, BizActLoginSSO, "身份认证·用户登录/SSO", 4},
	{2, BizActRegister, "身份认证·账号注册", 3},
	{2, BizActPasswordReset, "身份认证·密码重置/修改", 4},
	{2, BizActMFAOTP, "身份认证·短信验证码/MFA", 3},
	{2, BizActTokenExchange, "身份认证·令牌换取/刷新", 4},
	{2, BizActPrivilegeManage, "身份认证·权限/角色管理", 4},
	{2, BizActLogoutRevoke, "身份认证·登出与会话吊销", 3},

	// Domain 3: commerce (16..20, count=5)
	{3, BizActCartQuote, "电商交易·购物车/询价", 2},
	{3, BizActOrderCheckout, "电商交易·提交订单/结算", 3},
	{3, BizActOrderQuery, "电商交易·订单查询", 2},
	{3, BizActCouponPromo, "电商交易·优惠券/营销活动", 3},
	{3, BizActShippingLogistics, "电商交易·仓储库存与物流履约", 2},

	// Domain 4: account (21..23, count=3)
	{4, BizActProfileRead, "客户档案·个人信息查询", 3},
	{4, BizActProfileUpdate, "客户档案·资料修改", 3},
	{4, BizActKYCVerify, "客户档案·实名认证/KYC", 4},

	// Domain 5: ai_service (24..26, count=3)
	{5, BizActChatCompletion, "AI服务·大模型对话推理", 3},
	{5, BizActEmbeddingRAG, "AI服务·向量/知识库检索", 2},
	{5, BizActAgentToolCall, "AI服务·智能体工具/MCP调用", 4},

	// Domain 6: data_file (27..29, count=3)
	{6, BizActFileUpload, "数据文件·文件附件上传", 3},
	{6, BizActFileDownload, "数据文件·文件制品下载", 2},
	{6, BizActBulkExport, "数据文件·批量导出/BI报表", 4},

	// Domain 7: content (30..32, count=3)
	{7, BizActSearchQuery, "内容服务·搜索与列表查询", 1},
	{7, BizActContentPublish, "内容服务·内容发布与评论", 2},
	{7, BizActStaticAsset, "内容服务·静态前端资源", 1},

	// Domain 8: admin_ops (33..35, count=3)
	{8, BizActAdminControl, "运维后台·管理控制与发布操作", 4},
	{8, BizActConfigUpdate, "运维后台·系统配置变更", 4},
	{8, BizActHealthMetrics, "运维后台·健康监控与遥测探针", 1},

	// Domain 9: integration (36..37, count=2)
	{9, BizActWebhookNotify, "开放集成·Webhook事件回调", 3},
	{9, BizActRPCGateway, "开放集成·统一网关/gRPC/SOAP", 3},

	// Domain 10: workflow_collab (38..40, count=3)
	{10, BizActTicketApproval, "协同办公·工单与OA审批", 3},
	{10, BizActNotificationSend, "协同办公·消息通知触达", 2},
	{10, BizActBookingReserve, "协同办公·预约挂号与预订", 3},
}

var bizDomActSlice = [bizModelDomCount]struct{ off, cnt uint8 }{
	0:  {0, 0},
	1:  {0, 9},
	2:  {9, 7},
	3:  {16, 5},
	4:  {21, 3},
	5:  {24, 3},
	6:  {27, 3},
	7:  {30, 3},
	8:  {33, 3},
	9:  {36, 2},
	10: {38, 3},
}

// BizModelDomainIndex maps an HTTPBizDomain to its SVBIZ001 index (0..10), or -1 if unknown.
func BizModelDomainIndex(d HTTPBizDomain) int {
	if d == "" || d == "none" {
		return 0
	}
	for i := 1; i < bizModelDomCount; i++ {
		if bizModelDomains[i] == d {
			return i
		}
	}
	return -1
}

// BizModelActionIndex maps an HTTPBizAction to its SVBIZ001 index (0..40), or -1 if none/unknown.
func BizModelActionIndex(a HTTPBizAction) int {
	if a == "" || a == "none" {
		return -1
	}
	for i := 0; i < bizModelActCount; i++ {
		if bizModelActions[i].action == a {
			return i
		}
	}
	return -1
}

// BizDomTree represents a branchless depth-4 binary feature-bit decision tree
// contributing quantized multi-class logit residuals to the 11-class domain head.
type BizDomTree struct {
	Feat [15]uint16
	Leaf [16][bizModelDomCount]int16
}

// BizActTree represents a branchless depth-4 binary feature-bit decision tree
// contributing quantized logit residuals to a single domain's action sub-head.
type BizActTree struct {
	Feat [15]uint16
	Leaf [16][bizModelMaxDomActs]int16
}

// HTTPBizModelData holds the complete quantized SparseLinear + Depth-4 GBDT
// parameters and calibrated <=1% FPR abstain thresholds for SVBIZ001.
type HTTPBizModelData struct {
	DomTemp      float32
	ActTemp      float32
	DomMinProb   [bizModelDomCount]float32
	DomMinMargin [bizModelDomCount]int32
	DomBias      [bizModelDomCount]int32
	DomWeights   [BizVecDim][bizModelDomCount]int16
	DomTrees     []BizDomTree

	ActBias    [bizModelActCount]int32
	ActWeights [BizVecDim][bizModelActCount]int16
	ActTrees   [bizModelDomCount][]BizActTree
}

//go:embed assets/http_biz_v1.svb
var defaultHTTPBizModelBytes []byte

var loadDefaultHTTPBizModel = sync.OnceValues(func() (*HTTPBizModelData, error) {
	if len(defaultHTTPBizModelBytes) == 0 {
		return nil, errors.New("secvec: empty embedded http_biz_v1.svb")
	}
	return DecodeHTTPBizModel(defaultHTTPBizModelBytes)
})

// EncodeHTTPBizModel serializes an HTTPBizModelData into the compact SVBIZ001
// binary format with a trailing CRC32-IEEE checksum.
func EncodeHTTPBizModel(m *HTTPBizModelData) ([]byte, error) {
	if m == nil {
		return nil, errors.New("secvec: nil HTTPBizModelData")
	}
	if len(m.DomTrees) > 1024 {
		return nil, errors.New("secvec: too many domain trees")
	}
	buf := make([]byte, 0, 900*1024)
	apU16 := func(v uint16) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		buf = append(buf, b[:]...)
	}
	apI16 := func(v int16) { apU16(uint16(v)) }
	apU32 := func(v uint32) {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		buf = append(buf, b[:]...)
	}
	apI32 := func(v int32) { apU32(uint32(v)) }
	apF32 := func(v float32) { apU32(math.Float32bits(v)) }

	buf = append(buf, bizModelMagic...)
	apU16(BizVecDim)
	apU16(bizModelDomCount)
	apU16(bizModelActCount)
	apU16(uint16(len(m.DomTrees)))
	for d := 0; d < bizModelDomCount; d++ {
		if len(m.ActTrees[d]) > 256 {
			return nil, errors.New("secvec: too many action trees")
		}
		apU16(uint16(len(m.ActTrees[d])))
	}
	apF32(m.DomTemp)
	apF32(m.ActTemp)
	for d := 0; d < bizModelDomCount; d++ {
		apF32(m.DomMinProb[d])
	}
	for d := 0; d < bizModelDomCount; d++ {
		apI32(m.DomMinMargin[d])
	}
	for d := 0; d < bizModelDomCount; d++ {
		apI32(m.DomBias[d])
	}
	for dim := 0; dim < BizVecDim; dim++ {
		for d := 0; d < bizModelDomCount; d++ {
			apI16(m.DomWeights[dim][d])
		}
	}
	for i := range m.DomTrees {
		tr := &m.DomTrees[i]
		for k := 0; k < 15; k++ {
			apU16(tr.Feat[k])
		}
		for lf := 0; lf < 16; lf++ {
			for d := 0; d < bizModelDomCount; d++ {
				apI16(tr.Leaf[lf][d])
			}
		}
	}
	for a := 0; a < bizModelActCount; a++ {
		apI32(m.ActBias[a])
	}
	for dim := 0; dim < BizVecDim; dim++ {
		for a := 0; a < bizModelActCount; a++ {
			apI16(m.ActWeights[dim][a])
		}
	}
	for d := 0; d < bizModelDomCount; d++ {
		cnt := int(bizDomActSlice[d].cnt)
		for i := range m.ActTrees[d] {
			tr := &m.ActTrees[d][i]
			for k := 0; k < 15; k++ {
				apU16(tr.Feat[k])
			}
			for lf := 0; lf < 16; lf++ {
				for k := 0; k < cnt; k++ {
					apI16(tr.Leaf[lf][k])
				}
			}
		}
	}
	crc := crc32.ChecksumIEEE(buf)
	apU32(crc)
	return buf, nil
}

// DecodeHTTPBizModel validates and unpacks an SVBIZ001 model binary.
func DecodeHTTPBizModel(data []byte) (*HTTPBizModelData, error) {
	if len(data) < 48 || string(data[:8]) != bizModelMagic {
		return nil, errors.New("secvec: invalid SVBIZ001 header")
	}
	body := data[:len(data)-4]
	wantCRC := binary.LittleEndian.Uint32(data[len(data)-4:])
	if crc32.ChecksumIEEE(body) != wantCRC {
		return nil, errors.New("secvec: SVBIZ001 checksum mismatch")
	}
	off := 8
	rdU16 := func() (uint16, bool) {
		if off+2 > len(body) {
			return 0, false
		}
		v := binary.LittleEndian.Uint16(body[off : off+2])
		off += 2
		return v, true
	}
	rdI16 := func() (int16, bool) {
		v, ok := rdU16()
		return int16(v), ok
	}
	rdU32 := func() (uint32, bool) {
		if off+4 > len(body) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(body[off : off+4])
		off += 4
		return v, true
	}
	rdI32 := func() (int32, bool) {
		v, ok := rdU32()
		return int32(v), ok
	}
	rdF32 := func() (float32, bool) {
		v, ok := rdU32()
		return math.Float32frombits(v), ok
	}

	dimN, ok1 := rdU16()
	domN, ok2 := rdU16()
	actN, ok3 := rdU16()
	domTreeN, ok4 := rdU16()
	if !ok1 || !ok2 || !ok3 || !ok4 || dimN != BizVecDim || domN != bizModelDomCount || actN != bizModelActCount {
		return nil, errors.New("secvec: incompatible SVBIZ001 dimensions")
	}
	var actTreeN [bizModelDomCount]uint16
	for d := 0; d < bizModelDomCount; d++ {
		v, ok := rdU16()
		if !ok {
			return nil, errors.New("secvec: truncated SVBIZ001 action tree counts")
		}
		actTreeN[d] = v
	}

	m := &HTTPBizModelData{}
	var ok bool
	if m.DomTemp, ok = rdF32(); !ok || !(m.DomTemp > 0) {
		return nil, errors.New("secvec: invalid SVBIZ001 DomTemp")
	}
	if m.ActTemp, ok = rdF32(); !ok || !(m.ActTemp > 0) {
		return nil, errors.New("secvec: invalid SVBIZ001 ActTemp")
	}
	for d := 0; d < bizModelDomCount; d++ {
		if m.DomMinProb[d], ok = rdF32(); !ok {
			return nil, errors.New("secvec: truncated DomMinProb")
		}
	}
	for d := 0; d < bizModelDomCount; d++ {
		if m.DomMinMargin[d], ok = rdI32(); !ok {
			return nil, errors.New("secvec: truncated DomMinMargin")
		}
	}
	for d := 0; d < bizModelDomCount; d++ {
		if m.DomBias[d], ok = rdI32(); !ok {
			return nil, errors.New("secvec: truncated DomBias")
		}
	}
	for dim := 0; dim < BizVecDim; dim++ {
		for d := 0; d < bizModelDomCount; d++ {
			if m.DomWeights[dim][d], ok = rdI16(); !ok {
				return nil, errors.New("secvec: truncated DomWeights")
			}
		}
	}
	m.DomTrees = make([]BizDomTree, domTreeN)
	for i := range m.DomTrees {
		tr := &m.DomTrees[i]
		for k := 0; k < 15; k++ {
			v, okf := rdU16()
			if !okf || v >= BizVecDim {
				return nil, errors.New("secvec: invalid DomTree feature index")
			}
			tr.Feat[k] = v
		}
		for lf := 0; lf < 16; lf++ {
			for d := 0; d < bizModelDomCount; d++ {
				if tr.Leaf[lf][d], ok = rdI16(); !ok {
					return nil, errors.New("secvec: truncated DomTree leaves")
				}
			}
		}
	}
	for a := 0; a < bizModelActCount; a++ {
		if m.ActBias[a], ok = rdI32(); !ok {
			return nil, errors.New("secvec: truncated ActBias")
		}
	}
	for dim := 0; dim < BizVecDim; dim++ {
		for a := 0; a < bizModelActCount; a++ {
			if m.ActWeights[dim][a], ok = rdI16(); !ok {
				return nil, errors.New("secvec: truncated ActWeights")
			}
		}
	}
	for d := 0; d < bizModelDomCount; d++ {
		cnt := int(bizDomActSlice[d].cnt)
		m.ActTrees[d] = make([]BizActTree, actTreeN[d])
		for i := range m.ActTrees[d] {
			tr := &m.ActTrees[d][i]
			for k := 0; k < 15; k++ {
				v, okf := rdU16()
				if !okf || v >= BizVecDim {
					return nil, errors.New("secvec: invalid ActTree feature index")
				}
				tr.Feat[k] = v
			}
			for lf := 0; lf < 16; lf++ {
				for k := 0; k < cnt; k++ {
					if tr.Leaf[lf][k], ok = rdI16(); !ok {
						return nil, errors.New("secvec: truncated ActTree leaves")
					}
				}
			}
		}
	}
	if off != len(body) {
		return nil, errors.New("secvec: trailing bytes in SVBIZ001")
	}
	return m, nil
}

// Predict evaluates the two-stage sparse feature-major linear + branchless
// depth-4 GBDT model over v in O(nnz) with zero heap allocations.
func (m *HTTPBizModelData) Predict(v *HTTPBizVector) (HTTPBizDomain, HTTPBizAction, string, uint8, float32) {
	if m == nil || v == nil {
		return "", "", "", 0, 0
	}

	// Stage 1: 11-class Domain Head (O(nnz) sparse feature-major accumulation)
	domLogits := m.DomBias
	for w := 0; w < BizVecWords; w++ {
		mask := v[w]
		base := w << 6
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			row := &m.DomWeights[base+bit]
			for d := 0; d < bizModelDomCount; d++ {
				domLogits[d] += int32(row[d])
			}
		}
	}
	// Branchless depth-4 GBDT residual booster
	for i := range m.DomTrees {
		tr := &m.DomTrees[i]
		f0 := tr.Feat[0]
		idx := 1 + int((v[f0>>6]>>(f0&63))&1)
		f1 := tr.Feat[idx]
		idx = (idx << 1) + 1 + int((v[f1>>6]>>(f1&63))&1)
		f2 := tr.Feat[idx]
		idx = (idx << 1) + 1 + int((v[f2>>6]>>(f2&63))&1)
		f3 := tr.Feat[idx]
		leaf := ((idx << 1) + 1 + int((v[f3>>6]>>(f3&63))&1)) - 15
		lv := &tr.Leaf[leaf]
		for d := 0; d < bizModelDomCount; d++ {
			domLogits[d] += int32(lv[d])
		}
	}

	bestDom := 0
	bestLogit := domLogits[0]
	for d := 1; d < bizModelDomCount; d++ {
		if domLogits[d] > bestLogit {
			bestLogit = domLogits[d]
			bestDom = d
		}
	}
	if bestDom == 0 {
		return "", "", "", 0, 0
	}
	marginOverNone := bestLogit - domLogits[0]
	if marginOverNone < m.DomMinMargin[bestDom] {
		return "", "", "", 0, 0
	}

	invDomScale := 1.0 / (bizModelLogitScale * float64(m.DomTemp))
	var sumExp float64
	for d := 0; d < bizModelDomCount; d++ {
		diff := float64(domLogits[d]-bestLogit) * invDomScale
		if diff > -30.0 {
			sumExp += math.Exp(diff)
		}
	}
	pDom := float32(1.0 / sumExp)
	if pDom < m.DomMinProb[bestDom] {
		return "", "", "", 0, 0
	}

	// Stage 2: Conditional Action Sub-Head (ONLY evaluates the K_d actions of bestDom!)
	sl := bizDomActSlice[bestDom]
	off, cnt := int(sl.off), int(sl.cnt)
	if cnt == 0 {
		return "", "", "", 0, 0
	}
	var actLogits [bizModelMaxDomActs]int32
	for k := 0; k < cnt; k++ {
		actLogits[k] = m.ActBias[off+k]
	}
	for w := 0; w < BizVecWords; w++ {
		mask := v[w]
		base := w << 6
		for mask != 0 {
			bit := bits.TrailingZeros64(mask)
			mask &= mask - 1
			row := &m.ActWeights[base+bit]
			for k := 0; k < cnt; k++ {
				actLogits[k] += int32(row[off+k])
			}
		}
	}
	trees := m.ActTrees[bestDom]
	for i := range trees {
		tr := &trees[i]
		f0 := tr.Feat[0]
		idx := 1 + int((v[f0>>6]>>(f0&63))&1)
		f1 := tr.Feat[idx]
		idx = (idx << 1) + 1 + int((v[f1>>6]>>(f1&63))&1)
		f2 := tr.Feat[idx]
		idx = (idx << 1) + 1 + int((v[f2>>6]>>(f2&63))&1)
		f3 := tr.Feat[idx]
		leaf := ((idx << 1) + 1 + int((v[f3>>6]>>(f3&63))&1)) - 15
		lv := &tr.Leaf[leaf]
		for k := 0; k < cnt; k++ {
			actLogits[k] += int32(lv[k])
		}
	}

	bestK := 0
	bestActLogit := actLogits[0]
	for k := 1; k < cnt; k++ {
		if actLogits[k] > bestActLogit {
			bestActLogit = actLogits[k]
			bestK = k
		}
	}
	invActScale := 1.0 / (bizModelLogitScale * float64(m.ActTemp))
	var actSumExp float64
	for k := 0; k < cnt; k++ {
		diff := float64(actLogits[k]-bestActLogit) * invActScale
		if diff > -30.0 {
			actSumExp += math.Exp(diff)
		}
	}
	pAct := float32(1.0 / actSumExp)
	conf := float32(math.Sqrt(float64(pDom * pAct)))
	if conf > 0.99 {
		conf = 0.99
	} else if conf < 0.30 {
		conf = 0.30
	}
	meta := &bizModelActions[off+bestK]
	return bizModelDomains[bestDom], meta.action, meta.cnName, meta.criticality, conf
}
