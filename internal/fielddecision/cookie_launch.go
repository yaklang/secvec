package fielddecision

// A missing proof includes hash collisions and dynamic spellings.
// Only a verified exclusion can remove an otherwise eligible production.
func CookieLaunchPossible(eligible, excluded, dynamic bool) bool {
	return eligible && (!excluded || dynamic)
}

// ResolvePhrase consumes only the result for the selected interval.
// A complete negative proof closes its own branch. Other productions
// retain their separate evidence.
func ResolvePhrase(plan OperandPlan, selected, accepted bool) OperandPlan {
	if !selected || plan != CheckLaunch && plan != CheckWrapper {
		return plan
	}
	if accepted {
		return OperandPresent
	}
	return 0
}
