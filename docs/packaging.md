---
title: "Packaging"
---

# Packaging

This repository centralizes common package metadata in [`Directory.Build.props`](../Directory.Build.props) and dependency versions in [`Directory.Packages.props`](../Directory.Packages.props).

## Version Source

- Update [`Directory.Build.props`](../Directory.Build.props) to change the repository version.
- Keep shared package versions in [`Directory.Packages.props`](../Directory.Packages.props).

## Local Pack Commands

```bash
dotnet pack src/Incursa.Quic/Incursa.Quic.csproj -c Release
dotnet pack src/Incursa.Quic.Qlog/Incursa.Quic.Qlog.csproj -c Release
```

- `src/Incursa.Quic.Qlog/Incursa.Quic.Qlog.csproj` packs as `Incursa.Quic.Diagnostics.Qlog`.

## Package Contents

- Package readmes come from the project-local `README.md` files.
- The shared [NuGet import](../NuGet/PackageIcon.props) packs the [Incursa icon](../NuGet/icon.png) at the root of every package. Verify that the embedded manifest names `icon.png` and that the archive contains one copy matching the source image.
- Symbols are emitted as `snupkg` files through the shared build configuration.

## Release Checks

- [`scripts/release/Invoke-ReleaseVersioning.ps1`](../scripts/release/Invoke-ReleaseVersioning.ps1): calculate or apply the next version.
- [`scripts/release/validate-public-api-versioning.ps1`](../scripts/release/validate-public-api-versioning.ps1): validate shipped public API baselines against a release tag.
- [`.github/workflows/publish-nuget-packages.yml`](../.github/workflows/publish-nuget-packages.yml): publish the tagged `Incursa.Quic` package.
