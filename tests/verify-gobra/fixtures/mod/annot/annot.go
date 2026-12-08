package annot

// A contract with a syntax error. Gobra reports a parse error on the
// contract line: an annotation mistake (typecheck), never "unsupported".

//@ requires x >= 0 && && x < 10
//@ ensures res >= 0
func Id(x int) (res int) {
	return x
}
