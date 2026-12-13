#!/bin/sh
# Downloads the DoD InstallRoot streams that are not committed, ECA and WCF, which the integration
# tests also read; each test skips a stream that is absent.
#
# DoD.ir4 and JITC.ir4 are committed as test vectors and are not fetched here. Verification works as
# of each member's own timestamp, so an old stream is still a valid vector, and a test that read
# whatever DISA published today would fail for reasons unrelated to this crate. Replacing a
# committed vector is a deliberate change: fetch it by hand and commit it with whatever the tests
# need updating.
set -e
dir="$(dirname "$0")/fixtures"
mkdir -p "$dir"
for s in ECA WCF; do
  curl -sS -o "$dir/$s.ir4" "https://crl.gds.disa.mil/pke/config/$s.ir4"
  echo "fetched $s.ir4 ($(wc -c < "$dir/$s.ir4" | tr -d ' ') bytes)"
done
