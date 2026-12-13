# Release Scripts

## Scripts

- [`Invoke-ReleaseVersioning.ps1`](Invoke-ReleaseVersioning.ps1) calculates or applies the next package version and can tag the release commit.
- [`validate-public-api-versioning.ps1`](validate-public-api-versioning.ps1) checks the version against the public API baseline rules.
- [`Test-IncursaQuicPackageConformance.ps1`](Test-IncursaQuicPackageConformance.ps1) proves a locally packed `Incursa.Quic` candidate is the exact binary consumed by the ProtocolLab internal Raw QUIC server and runs the five deterministic download/slow-reader correctness tests with no source-root fallback.
- [`qualify_packages.py`](qualify_packages.py) verifies the complete Release output, package dependencies, provenance, Rio artwork and conformance evidence before creating a qualification manifest.
- [`test_qualify_packages.py`](test_qualify_packages.py) tests the actual packages and rejects altered contents, stale evidence and unauthorized release intent.

## Version source

- The repo version is stored in [`Directory.Build.props`](../../Directory.Build.props).
- The initial package version is `1.0.0`.

## Package-backed Raw QUIC release gate

The qualification workflow requires package-backed Raw QUIC conformance
before staging a candidate. The fixture checkout uses the existing read-only
repository token. The gate rejects `PROTOCOL_LAB_INCURSA_QUIC_SOURCE_ROOT`,
checks the server's resolved package identity and binary hash, and records
the test results locally. Only the packages and their manifest
belong in the candidate archive. Keep fixture contents, logs and TRX files
out of public artifacts.

Candidate restores use an artifact-local, package-SHA-addressed NuGet cache so
a previous local build with the same package ID and version cannot substitute
different bytes. The helper does not clear or modify the user's global NuGet
package cache. Its short SHA-derived directory also keeps restored package paths
below common Windows path-length limits.
