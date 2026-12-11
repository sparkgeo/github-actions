// Clean module for the dep-scan-go.yml dogfood job: golang.org/x/text at a
// fixed version. The vulnerable copy the govulncheck job scans (x/text v0.3.6)
// is written at test time by tests/govulncheck/vulnerable-module.sh.
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() {
	fmt.Println(language.MustParse("en-US"))
}
