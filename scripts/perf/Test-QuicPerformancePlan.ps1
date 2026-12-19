# Exercise plan generation without starting any benchmark or harness.
[CmdletBinding()]
param([Parameter(Mandatory)][string] $ArtifactsRoot)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$wrapper = Join-Path $PSScriptRoot 'Invoke-QuicPerformanceLane.ps1'
$root = Join-Path ([IO.Path]::GetFullPath($ArtifactsRoot)) ("plans-" + [guid]::NewGuid().ToString('N'))
$missing = Join-Path $root 'unavailable'
$common = @{
    ArtifactsRoot = $root
    ProtocolLabRoot = $missing
    ProtocolLabExecutionRoot = $missing
    PowerShellPath = Join-Path $root 'no-executable'
}

function Assert-Plan([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw $Message }
}

function Invoke-Preview([string] $Id, [hashtable] $Options) {
    & $wrapper @common @Options -DryRun -RunIdPrefix $Id 6>$null
    $path = Join-Path $root "$Id/lane-summary.json"
    $result = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    Assert-Plan ($result.schemaVersion -eq 'incursa.quic.performance-lane-summary.v1') 'Unexpected plan schema.'
    Assert-Plan ($result.dryRun -and $result.evidenceQuality -eq 'plan-only') 'Preview must identify itself.'
    Assert-Plan ($result.runIdPrefix -eq $Id -and $result.status -eq 'passed') 'Plan generation failed.'
    return $result
}

function Test-MeasurementShapes {
    foreach ($lane in 'Smoke', 'Confidence') {
        $plan = Invoke-Preview $lane @{ Lane = $lane }
        Assert-Plan ($plan.lane -eq $lane -and $plan.surface -eq 'RawQuicMultiplex') 'Unexpected lane or surface.'
        $shape = $plan.laneShape
        if ($lane -eq 'Smoke') {
            Assert-Plan ($shape.benchmarkJob -eq 'Dry' -and $shape.repetitions -eq 1) 'Wrong smoke profile.'
        }
        else {
            Assert-Plan ($shape.benchmarkJob -eq 'Short' -and $shape.repetitions -eq 9) 'Wrong confidence profile.'
        }

        $jobs = @($plan.protocolLab.runs)
        Assert-Plan ($jobs.Count -eq 1 -and $jobs[0].implementation -eq 'quic-dotnet-raw-dev') 'Expected a raw QUIC job.'
        Assert-Plan ($plan.commands.Count -eq $plan.benchmarkDotNet.filters.Count + 1) 'Missing planned command.'
        Assert-Plan ($plan.commands[-1].Command.Contains($jobs[0].scenario)) 'Missing scenario on the planned command.'
    }
}

function Test-JobSelection {
    $options = @{
        Surface = 'CoreProtocolLab'
        RawQuicConnections = 3
        RawQuicStreamsPerConnection = 7
        RawQuicScenario = 'quic.transport.duplex-streams'
        Http3Connections = 5
        Http3StreamsPerConnection = 11
    }
    $paired = Invoke-Preview 'paired' $options
    Assert-Plan ($paired.commands.Count -eq 2 -and $paired.protocolLab.runs.Count -eq 2) 'Expected both transports.'
    $raw = $paired.protocolLab.runs | Where-Object jobId -EQ 'raw-quic'
    $http = $paired.protocolLab.runs | Where-Object jobId -EQ 'h3'
    Assert-Plan ($raw.connections -eq 3 -and $raw.streamsPerConnection -eq 7 -and
        $raw.scenario -eq $options.RawQuicScenario) 'Wrong raw QUIC parameters.'
    Assert-Plan ($http.connections -eq 5 -and $http.streamsPerConnection -eq 11 -and
        $http.scenario -eq 'http3.core.status') 'HTTP/3 parameters crossed transport boundaries.'
    Assert-Plan ($raw.runId -ne $http.runId) 'Each transport needs a distinct run ID.'

    $onlyRaw = Invoke-Preview 'raw' ($options + @{ SkipHttp3ProtocolLab = $true })
    $onlyHttp = Invoke-Preview 'http' ($options + @{ SkipRawQuicProtocolLab = $true })
    Assert-Plan ($onlyRaw.commands.Count -eq 1 -and $onlyRaw.protocolLab.runs[0].jobId -eq 'raw-quic') 'HTTP/3 exclusion failed.'
    Assert-Plan ($onlyHttp.commands.Count -eq 1 -and $onlyHttp.protocolLab.runs[0].jobId -eq 'h3') 'Raw QUIC exclusion failed.'
    $none = Invoke-Preview 'neither' ($options + @{ SkipProtocolLab = $true })
    Assert-Plan ($none.commands.Count -eq 0 -and $none.protocolLab.skipped) 'Excluded jobs must not run.'
}

function Test-BenchmarkOnly {
    foreach ($surface in 'PublicApiStream', 'RawQuicSendCore', 'RawQuicMultiplex') {
        $plan = Invoke-Preview $surface @{ Surface = $surface; SkipProtocolLab = ($surface -eq 'RawQuicMultiplex') }
        Assert-Plan ($plan.protocolLab.skipped -and $plan.protocolLab.runs.Count -eq 0) 'Unexpected harness dependency.'
        Assert-Plan ($plan.commands.Count -gt 0 -and $plan.commands.Count -eq $plan.benchmarkDotNet.filters.Count) 'Expected benchmark commands.'
    }
    & $wrapper @common -RunIdPrefix 'skip-all' -SkipBenchmarks -SkipProtocolLab 6>$null
    $empty = Get-Content -LiteralPath (Join-Path $root 'skip-all/lane-summary.json') -Raw | ConvertFrom-Json
    Assert-Plan (-not $empty.dryRun -and $empty.commands.Count -eq 0) 'Skipping all jobs still required a dependency.'
}

function Test-InvalidSelection {
    foreach ($argsToReject in @(@{ Lane = 'unknown' }, @{ Surface = 'unknown' })) {
        try {
            & $wrapper @common @argsToReject -DryRun -RunIdPrefix 'invalid' 6>$null
            throw 'Expected an invalid selection error.'
        }
        catch [System.Management.Automation.ParameterBindingException] {
            Assert-Plan (-not (Test-Path -LiteralPath (Join-Path $root 'invalid'))) 'Rejected input created a run.'
        }
    }
}

function Test-ExecutionRoot {
    try {
        & $wrapper @common -RunIdPrefix 'real' -SkipBenchmarks 6>$null
        throw 'Expected an unavailable dependency error.'
    }
    catch {
        Assert-Plan ($_.Exception.Message -like '*execution root was not found*') 'A real job needs a runnable harness.'
    }
}

function Test-DryRunIsolation {
    $fixture = Join-Path $root 'fixture'
    $scripts = Join-Path $fixture 'scripts/benchmarking'
    $prior = Join-Path $fixture '.artifacts/runs/reused-quic-transport-v1-comparison'
    New-Item -ItemType Directory -Path $scripts, $prior -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $scripts 'Invoke-ProtocolLabBenchmarkSet.ps1') -Value "throw 'Should never run.'"
    Set-Content -LiteralPath (Join-Path $fixture 'Incursa.ProtocolLab.sln') -Value ''
    $stale = Join-Path $prior 'aggregate-results.json'
    Set-Content -LiteralPath $stale -Value 'unreadable previous result'
    $local = $common.Clone()
    $local.ProtocolLabExecutionRoot = $fixture
    & $wrapper @local -RunIdPrefix 'reused' -SkipBenchmarks -DryRun -BaselineAggregatePath $stale -FailOnPerformanceGate 6>$null
    $preview = Get-Content -LiteralPath (Join-Path $root 'reused/lane-summary.json') -Raw | ConvertFrom-Json
    $rendered = Get-Content -LiteralPath (Join-Path $root 'reused/summary.md') -Raw
    Assert-Plan ($preview.commands.Count -eq 1 -and $preview.dryRun) 'An excluded component leaked into the plan.'
    Assert-Plan ($preview.performanceGate.status -eq 'dry-run' -and $preview.performanceGate.comparisons.Count -eq 0) 'A preview compared results.'
    $job = $preview.protocolLab.runs[0]
    Assert-Plan ($job.aggregatePath -eq $stale -and -not $job.aggregatePresent -and
        $job.cells.Count -eq 0 -and $null -eq $job.totals) 'A previous result was included.'
    Assert-Plan ($rendered.Contains('plan-only') -and $rendered.Contains('dry-run')) 'Preview labels are missing.'
    Assert-Plan ((Get-Content -LiteralPath $stale) -eq 'unreadable previous result') 'A prior aggregate was overwritten.'
}

$originalRoot = $env:PROTOCOL_LAB_EXECUTION_ROOT
try {
    $env:PROTOCOL_LAB_EXECUTION_ROOT = $null
    $failures = @()
    foreach ($test in 'Test-MeasurementShapes', 'Test-JobSelection', 'Test-BenchmarkOnly',
        'Test-InvalidSelection', 'Test-ExecutionRoot', 'Test-DryRunIsolation') {
        try {
            & $test
            Write-Output "Passed $test"
        }
        catch {
            $failures += "$test $($_.Exception.Message) $($_.ScriptStackTrace)"
        }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
}
finally {
    $env:PROTOCOL_LAB_EXECUTION_ROOT = $originalRoot
}
