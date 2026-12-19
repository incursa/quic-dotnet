// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.Metrics;
using System.Reflection;
using System.Runtime.CompilerServices;
using Incursa.Quic.Http3;

namespace Incursa.Quic.Tests;

/// <summary>
/// Scaffold-level tests that verify the repository wiring stays intact.
/// </summary>
public sealed class ScaffoldTests
{
    /// <summary>
    /// Ensures the library assembly can be loaded by the test project.
    /// </summary>
    [Fact]
    [Trait("Category", "Smoke")]
    public void LibraryAssemblyCanBeLoaded()
    {
        Assembly assembly = Assembly.Load("Incursa.Quic");

        Assert.Equal("Incursa.Quic", assembly.GetName().Name);
    }

    /// <summary>
    /// Ensures the package-relevant baseline files are present in the library project.
    /// </summary>
    [Fact]
    [Trait("Category", "Blocking")]
    public void PublicApiBaselineFilesExist()
    {
        string repoRoot = GetRepoRoot();
        string projectDirectory = Path.Combine(repoRoot, "src", "Incursa.Quic");

        Assert.True(File.Exists(Path.Combine(projectDirectory, "PublicAPI.Shipped.txt")));
        Assert.True(File.Exists(Path.Combine(projectDirectory, "PublicAPI.Unshipped.txt")));
        Assert.True(File.Exists(Path.Combine(projectDirectory, "README.md")));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0155")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void MetricsGuideDescribesPublishedInstruments()
    {
        RuntimeHelpers.RunClassConstructor(typeof(QuicMetrics).TypeHandle);
        RuntimeHelpers.RunClassConstructor(typeof(Http3Metrics).TypeHandle);
        var published = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, _) =>
        {
            if (instrument.Meter.Name is QuicMetrics.MeterName or Http3Metrics.MeterName)
            {
                string kind = instrument.GetType().Name.Split('`')[0];
                published.Add($"{instrument.Name} | {kind}");
            }
        };
        listener.Start();

        string guide = Path.Combine(GetRepoRoot(), "docs", "metrics.md");
        var documented = File.ReadLines(guide)
            .Where(line => line.StartsWith("| `incursa.", StringComparison.Ordinal))
            .Select(line => line.Split('|', StringSplitOptions.TrimEntries))
            .Select(cells => $"{cells[1].Trim('`')} | {cells[2]}");
        Assert.NotEmpty(published);
        Assert.Equal(published.Order(StringComparer.Ordinal), documented.Order(StringComparer.Ordinal));
    }

    private static string GetRepoRoot()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "src", "Incursa.Quic", "README.md")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("Unable to locate the repository root from the test output directory.");
    }
}
