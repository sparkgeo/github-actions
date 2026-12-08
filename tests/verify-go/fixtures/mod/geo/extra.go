package geo

// Helper is exported but its file is not on a mapped path.
func Helper() int { return 1 }

// Contains shares a name with strings.Contains, which FuzzCovered calls: not coverage.
func Contains(s string) bool { return s != "" }
