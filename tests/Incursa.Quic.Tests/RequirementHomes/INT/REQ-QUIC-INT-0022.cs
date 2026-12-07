// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Collection(QuicLoopbackNetworkTestCollection.Name)]
[Requirement("REQ-QUIC-INT-0022")]
public sealed class REQ_QUIC_INT_0022
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ConnectionMigrationServerProofProfileAddsDedicatedHostedCorroborationLane()
    {
        string workflow = ReadRepositoryFile(".github/workflows/interop-runner-handshake.yml");
        string helper = ReadRepositoryFile("scripts/interop/Invoke-QuicInteropRunner.ps1");
        string readme = ReadRepositoryFile("scripts/interop/README.md");
        string harnessReadme = ReadRepositoryFile("src/Incursa.Quic.InteropHarness/README.md");
        string setupScript = ReadRepositoryFile("src/Incursa.Quic.InteropHarness/setup.sh");
        string statusArchive = ReadRepositoryFile("docs/repository-status-archive.md");
        string spec = ReadRepositoryFile("specs/requirements/quic/SPEC-QUIC-INT.json");

        Assert.Contains("coverage_profile == 'connectionmigration-server-proof'", workflow, StringComparison.Ordinal);
        Assert.Contains("coverage_profile == 'connectionmigration-server-proof-blocked'", workflow, StringComparison.Ordinal);
        Assert.Contains("Run connectionmigration proof cell", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-neqo", workflow, StringComparison.Ordinal);
        Assert.Contains("implementation_slot: nginx", workflow, StringComparison.Ordinal);
        Assert.Contains("peer_slots: neqo-peer", workflow, StringComparison.Ordinal);
        Assert.Contains("ghcr.io/mozilla/neqo-qns:latest", workflow, StringComparison.Ordinal);
        Assert.DoesNotContain("server-connectionmigration-picoquic", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-ngtcp2-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-quiche-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("cloudflare/quiche-qns:latest", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-lsquic-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("litespeedtech/lsquic-qir:latest", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-quic-go-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-msquic-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("server-connectionmigration-aioquic-blocked", workflow, StringComparison.Ordinal);
        Assert.Contains("aiortc/aioquic-qns:latest", workflow, StringComparison.Ordinal);
        Assert.Contains("-TestCases \"${{ matrix.testcases }}\"", workflow, StringComparison.Ordinal);
        Assert.Contains("if: always()", workflow, StringComparison.Ordinal);

        Assert.Contains("TestCase = 'connectionmigration'", helper, StringComparison.Ordinal);
        Assert.Contains("RunnerTestCase = 'connectionmigration'", helper, StringComparison.Ordinal);
        Assert.Contains("Classification = 'supported-executed'", helper, StringComparison.Ordinal);
        Assert.Contains("Resolve-RunnerImplementationSlotName", helper, StringComparison.Ordinal);
        Assert.Contains("resolved peer implementation slot", helper, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("def _packet_has_decrypted_quic_frames", helper, StringComparison.Ordinal);
        Assert.Contains("Skipping undecryptable QUIC packet on new path", helper, StringComparison.Ordinal);
        Assert.Contains("First decryptable server packet on new path", helper, StringComparison.Ordinal);
        Assert.Contains("def _try_complete_migrated_path_validation_from_qlog", helper, StringComparison.Ordinal);
        Assert.Contains("Falling back to client qlog path-validation evidence", helper, StringComparison.Ordinal);
        Assert.Contains("def _patched_connection_migration_check", helper, StringComparison.Ordinal);
        Assert.Contains("Skipping QUIC packet without a complete UDP/IP path during active migration DCID check", helper, StringComparison.Ordinal);
        Assert.Contains("ip addr replace 193.167.100.110/32 dev eth0 preferred_lft 0", setupScript, StringComparison.Ordinal);
        Assert.Contains("ip -6 addr replace fd00:cafe:cafe:100::110/128 dev eth0 preferred_lft 0", setupScript, StringComparison.Ordinal);

        Assert.Contains("connectionmigration-server-proof", readme, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("connectionmigration-server-proof-blocked", readme, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("distinct local `nginx` slot", readme, StringComparison.Ordinal);
        Assert.Contains("`neqo-peer` as the peer alias", readme, StringComparison.Ordinal);
        Assert.Contains("actual runner client slot to `neqo`", readme, StringComparison.Ordinal);
        Assert.Contains("ngtcp2`, `lsquic`, `quiche`, `quic-go`, `msquic`, and `aioquic", readme, StringComparison.Ordinal);
        Assert.Contains("connectionmigration-server-proof", harnessReadme, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("connectionmigration-server-proof-blocked", harnessReadme, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("distinct local `nginx` slot", harnessReadme, StringComparison.Ordinal);
        Assert.Contains("`neqo-peer` as the peer alias", harnessReadme, StringComparison.Ordinal);
        Assert.Contains("actual runner client slot to `neqo`", harnessReadme, StringComparison.Ordinal);
        Assert.Contains("preferred_lft 0", harnessReadme, StringComparison.Ordinal);
        Assert.Contains("ngtcp2`, `lsquic`, `quiche`, `quic-go`, `msquic`, and `aioquic", harnessReadme, StringComparison.Ordinal);
        Assert.Contains("connectionmigration-server-proof", statusArchive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("connectionmigration-server-proof-blocked", statusArchive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("distinct local `nginx` slot", statusArchive, StringComparison.Ordinal);
        Assert.Contains("`neqo-peer` as the reported peer alias", statusArchive, StringComparison.Ordinal);
        Assert.Contains("actual runner client slot to `neqo`", statusArchive, StringComparison.Ordinal);
        Assert.Contains("ghcr.io/mozilla/neqo-qns:latest", statusArchive, StringComparison.Ordinal);
        Assert.Contains("replacement-slot collision", statusArchive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("single path in use", statusArchive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("25867235353", statusArchive, StringComparison.Ordinal);
        Assert.Contains("TLS alert 50", statusArchive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("25868496912", statusArchive, StringComparison.Ordinal);
        Assert.Contains("fd00:cafe:cafe:100::110", statusArchive, StringComparison.Ordinal);
        Assert.Contains("preferred_lft 0", statusArchive, StringComparison.Ordinal);
        Assert.Contains("ngtcp2`, `lsquic`, `quiche`, `quic-go`, `msquic`, and `aioquic", statusArchive, StringComparison.Ordinal);
        Assert.Contains("REQ-QUIC-INT-0022", spec, StringComparison.Ordinal);
        Assert.Contains("connectionmigration-server-proof", spec, StringComparison.Ordinal);
        Assert.Contains("connectionmigration-server-proof-blocked", spec, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("against `neqo` by replacing a distinct local server slot", spec, StringComparison.Ordinal);
        Assert.Contains("`neqo-peer` as the reported peer alias", spec, StringComparison.Ordinal);
        Assert.Contains("normalizing the actual runner peer slot to `neqo`", spec, StringComparison.Ordinal);
        Assert.Contains("ngtcp2`, `lsquic`, `quiche`, `quic-go`, `msquic`, and `aioquic", spec, StringComparison.Ordinal);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MajorPeerMatrixStillExcludesConnectionMigration()
    {
        string workflow = ReadRepositoryFile(".github/workflows/interop-runner-handshake.yml");
        string majorPeerMatrixJob = ExtractWorkflowSection(
            workflow,
            "  major-peer-matrix:",
            null);

        Assert.DoesNotContain("connectionmigration", majorPeerMatrixJob, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("handshake", majorPeerMatrixJob, StringComparison.Ordinal);
        Assert.Contains("resumption", majorPeerMatrixJob, StringComparison.Ordinal);
    }

    private static string ReadRepositoryFile(string relativePath)
    {
        string repoRoot = FindRepoRoot();
        string candidate = Path.Combine(repoRoot, relativePath);
        if (File.Exists(candidate))
        {
            return File.ReadAllText(candidate);
        }

        throw new InvalidOperationException($"Unable to locate '{relativePath}' under '{repoRoot}'.");
    }

    private static string ExtractWorkflowSection(
        string workflow,
        string startMarker,
        string? endMarker)
    {
        int startIndex = workflow.IndexOf(startMarker, StringComparison.Ordinal);
        Assert.True(startIndex >= 0, $"Unable to find workflow section start marker '{startMarker}'.");

        int endIndex = endMarker is null
            ? workflow.Length
            : workflow.IndexOf(endMarker, startIndex + startMarker.Length, StringComparison.Ordinal);
        Assert.True(endIndex > startIndex, $"Unable to find workflow section end marker '{endMarker}'.");

        return workflow[startIndex..endIndex];
    }

    private static string FindRepoRoot()
    {
        DirectoryInfo? current = new(AppContext.BaseDirectory);
        while (current is not null)
        {
            string gitMarker = Path.Combine(current.FullName, ".git");
            string specMarker = Path.Combine(current.FullName, "specs", "requirements", "quic", "SPEC-QUIC-INT.json");
            string helperMarker = Path.Combine(current.FullName, "scripts", "interop", "Invoke-QuicInteropRunner.ps1");
            if ((Directory.Exists(gitMarker) || File.Exists(gitMarker)) && File.Exists(specMarker) && File.Exists(helperMarker))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException("Unable to locate the repository root for the connectionmigration hosted-proof requirement home test.");
    }
}
