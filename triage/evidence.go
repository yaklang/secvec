package triage

import "github.com/yaklang/secvec"

// CalibrationAdvice distinguishes a routing hint from evidence that the
// classifier is the first point of divergence. It never grants permission
// to fit on either the example or its contrast.
func CalibrationAdvice(path *secvec.FieldExecution, contrasted, separable bool) (status, action string) {
	switch {
	case path != nil && path.ZeroSignal:
		return "check_field_route", "先复核该字段在 " + path.Route + " 的提前退出条件。用同字段的相邻反例验证，确认哪些证据实际进入了裁决。"
	case !contrasted:
		return "needs_contrast", "当前只有模型层假设。补充同位置、同封装的最小差异正反对照，核对表征可分性。"
	case !separable:
		return "check_representation", "对照尚未证明表征可分。先检查输入完整性、边界和结构投影。"
	default:
		return "contrast_separable", "对照表征可分。先独立核实标签和裁决路径，校准时只使用明确获准的训练集。"
	}
}
