#!/usr/bin/env bash
# Writes the govulncheck test module into <dir>: golang.org/x/text v0.3.6
# carries GO-2021-0113 (language.Parse, reached through MustParse) and
# GO-2022-1059 (language.ParseAcceptLanguage, imported but never called), so
# one finding is reachable and one is not. Generated at test time so that no
# vulnerable or end-of-life manifest is committed; the ci.yml govulncheck job
# runs this before pointing the composite at <dir>.
set -euo pipefail
[ "$#" -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <dir>" >&2; exit 2; }
mkdir -p "$1"

cat > "$1/go.mod" <<'EOF'
module example.com/govulncheck-fixture

go 1.21

require golang.org/x/text v0.3.6
EOF

cat > "$1/go.sum" <<'EOF'
golang.org/x/text v0.3.6 h1:aRYxNxv6iGQlyVaZmk6ZgYEDa+Jg18DxebPSrd6bg1M=
golang.org/x/text v0.3.6/go.mod h1:5Zoc/QRtKVWzQhOtBMvqHzDpF6irO9z98xDceosuGiQ=
golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e/go.mod h1:n7NCudcB/nEzxVGmLbDWY5pfWTLqBcC2KZ6jyYvM4mQ=
EOF

# The call must stay on line 14, column 32: ci.yml and the recorded stream assert main.go:14.
cat > "$1/main.go" <<'EOF'
// Fixture for the govulncheck composite (issue #180). golang.org/x/text
// v0.3.6 carries GO-2021-0113 (language.Parse, reached through MustParse
// below) and GO-2022-1059 (language.ParseAcceptLanguage, imported but never
// called), so one finding is reachable and one is not.
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() {
	fmt.Println(language.MustParse("en-US"))
}
EOF
