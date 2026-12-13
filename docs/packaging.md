---
title: "Packaging"
---

# Packaging

[Directory.Build.props](../Directory.Build.props) sets one stable package version.
[Directory.Packages.props](../Directory.Packages.props) supplies dependency versions.
The [ownership profile](../.github/signing/producer-profile.json) lists the
public packages, source projects and exact .NET 10 assemblies. Review any change
to this profile and its digest together with the signing policy.

## Local qualification

From a clean checkout with the SDK selected by `global.json`, use an empty
output directory and run the following in PowerShell.

```powershell
$PSNativeCommandUseErrorActionPreference = $true
$profile = Get-Content .github/signing/producer-profile.json -Raw | ConvertFrom-Json
foreach ($package in $profile.packages) {
    dotnet pack $package.project -c Release -o artifacts/packages -p:IncludeSymbols=false
}
python3 -B scripts/release/test_qualify_packages.py artifacts/packages (git rev-parse HEAD)
```

Each package embeds its project README and the shared [Rio icon](../NuGet/icon.png)
as `icon.png`. Each library DLL and XML file must match the corresponding
Release output. The diagnostics package ID is `Incursa.Quic.Diagnostics.Qlog`,
while the assembly remains `Incursa.Quic.Qlog.dll`. The separate `Incursa.Qlog`
and `Incursa.Qlog.Quic` packages are dependencies. Never copy them into the
adapter. Keep symbol archives separate from the signing batch.

## Compatibility and release review

- Run [the version checker](../scripts/release/validate-public-api-versioning.ps1)
  against the proposed stable tag. It checks shipped text baselines. Review
  unshipped additions and public surfaces without a text baseline as well.
- Compare each package with its previous release using `dotnet pack` with
  `-p:EnablePackageValidation=true` and `-p:PackageValidationBaselineVersion=<previous-version>`.
  A successful backward-compatibility check permits new members. Review
  additive APIs for a minor version before approving a patch.
- The [qualification workflow](../.github/workflows/publish-nuget-packages.yml)
  requires a first manual run on protected main with `SIGNED_RELEASES_ONLY=true`.
  Select exactly one mode. Use `sign_only` for signing review or
  `request_signed_promotion` for a separate public promotion review.
- Package-backed Raw QUIC conformance must pass against the same core package
  before staging. The construction job checks the packages against the hash
  manifest and attests the resulting archive.
- Signing requires independent ownership review and approval. Promotion also
  requires the protected publication environment to approve the attested
  candidate. The workflow has no direct NuGet upload or tag trigger.
