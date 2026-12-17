#!/usr/bin/env bash
# Build, vet, and test every Go module in this repository.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
failed=0

while IFS= read -r modfile; do
	dir="$(dirname "$modfile")"
	rel="${dir#"$root"/}"
	echo "==> $rel"

	if ! (cd "$dir" && go build ./...); then
		failed=1
		continue
	fi

	if find "$dir" -name '*.go' -not -path '*/.git/*' -print -quit | grep -q .; then
		if ! (cd "$dir" && go vet ./...); then
			failed=1
			continue
		fi
		if ! (cd "$dir" && go test -race ./...); then
			failed=1
		fi
	else
		echo "    (belum ada file Go — vet/test dilewati)"
	fi
done < <(find "$root" -name go.mod -not -path '*/.git/*' | sort)

exit "$failed"
