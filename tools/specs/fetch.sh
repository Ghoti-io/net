#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Net.
#
# Ghoti.io Net is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Put the specification texts this library is held to into .specs/: every
# file tools/specs/SHA256SUMS names, downloaded from the URL given there and
# checked against the SHA-256 pinned with it. A file already there that
# hashes as pinned is kept, so this needs the network only once. A download
# that does not hash as pinned is removed and the script fails, naming it; a
# file in .specs/ that the list does not name fails it too.
#
# .specs/ is excluded by .gitignore: the texts are read, not shipped.
#
# Usage:  tools/specs/fetch.sh     (also `make specs`)

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
dest="$root/.specs"
list="$root/tools/specs/SHA256SUMS"

entries() {
	grep -v '^#' "$list" | grep -v '^$'
}

hash_of() {
	sha256sum "$1" | cut -d' ' -f1
}

mkdir -p "$dest"
bad=0
entries | {
	while IFS='	' read -r want name url; do
		if [ -f "$dest/$name" ] && [ "$(hash_of "$dest/$name")" = "$want" ]; then
			printf 'have    %s\n' "$name"
			continue
		fi
		printf 'fetch   %s\n' "$url"
		if ! curl -sSfL -o "$dest/$name.part" "$url"; then
			rm -f "$dest/$name.part"
			printf 'specs: %s could not be downloaded\n' "$url" >&2
			exit 1
		fi
		got=$(hash_of "$dest/$name.part")
		if [ "$got" != "$want" ]; then
			rm -f "$dest/$name.part"
			printf 'specs: %s hashes as %s, pinned %s\n' "$name" "$got" "$want" >&2
			exit 1
		fi
		mv "$dest/$name.part" "$dest/$name"
		printf 'got     %s\n' "$name"
	done
}

for f in "$dest"/*; do
	[ -e "$f" ] || continue
	if ! entries | cut -f2 | grep -qx "$(basename "$f")"; then
		printf 'specs: %s is not named in tools/specs/SHA256SUMS\n' "$(basename "$f")" >&2
		bad=1
	fi
done
exit $bad
