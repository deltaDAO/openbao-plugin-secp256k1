#!/bin/sh
# Regenerates THIRD_PARTY_NOTICES.md from the vendored modules (vendor/modules.txt and the
# license files vendored with them). Run after `make deps`.
set -eu
cd "$(dirname "$0")/.."
{
  echo "# Third-party notices"
  echo
  echo "Go modules compiled into the plugin binary, as vendored in \`vendor/\`. Each module's"
  echo "license text is in \`vendor/<module path>/\`. MPL-2.0 modules are used unmodified; their"
  echo "source is the module at the listed version (also in \`vendor/\`)."
  echo
  echo "| Module | Version | License |"
  echo "| --- | --- | --- |"
  awk '/^# / {print $2, $3}' vendor/modules.txt | while read -r mod ver; do
    f=$(ls "vendor/$mod" 2>/dev/null | grep -iE '^(LICEN[CS]E|COPYING)' | head -1 || true)
    if [ -z "$f" ]; then lic="see module (no license file vendored)"; else
      t=$(head -c 4000 "vendor/$mod/$f")
      case "$t" in
        *"Mozilla Public License"*) lic="MPL-2.0";;
        *"Apache License"*) lic="Apache-2.0";;
        *"Permission is hereby granted, free of charge"*) lic="MIT";;
        *"Permission to use, copy, modify, and"*) lic="ISC";;
        *"Redistribution and use in source and binary forms"*) lic="BSD-style";;
        *) lic="see vendor/$mod/$f";;
      esac
    fi
    echo "| \`$mod\` | $ver | $lic |"
  done
} > THIRD_PARTY_NOTICES.md
