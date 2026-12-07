#!/usr/bin/env bash
# Download the NIST ACVP vector files for ML-DSA and SLH-DSA at a pinned commit of
# usnistgov/ACVP-Server and check them against the hashes in SHA256SUMS.
set -euo pipefail

commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/${commit}/gen-val/json-files"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for name in ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204 \
	SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205; do
	mkdir -p "${here}/${name}"
	curl -fsS -o "${here}/${name}/internalProjection.json" "${base}/${name}/internalProjection.json"
done

cd "${here}"
shasum -a 256 -c SHA256SUMS
