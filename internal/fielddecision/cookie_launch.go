package fielddecision

// A missing proof includes hash collisions and dynamic spellings.
// Only a verified exclusion can remove an otherwise eligible production.
func CookieLaunchPossible(eligible, excluded, dynamic bool) bool {
	return eligible && (!excluded || dynamic)
}
