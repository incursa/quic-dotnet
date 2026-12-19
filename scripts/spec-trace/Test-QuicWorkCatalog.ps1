# Check only the in-memory catalog. Never invoke the orchestration entry point.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-QuicInteropAutopilot.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
$functions = @(
    'New-LaneCatalog', 'New-OrchestrationState', 'Get-NormalizedStringList',
    'Get-NormalizedPathPrefixList', 'Get-BlockedLaneIds', 'Get-BlockedLaneRecord',
    'Get-NormalizedBlockedLaneRecords', 'Get-ObjectNotePropertyValue', 'Get-LaneRequirementSummary',
    'Test-RequirementMatchesFamilies', 'Get-LaneTemplateDefinitions', 'Get-SynthesizedLaneTemplateDefinitions',
    'Get-SynthesizedLaneSortScore', 'Get-SynthesizedLaneAllowedPathPrefixes',
    'Get-SynthesizedLaneForbiddenPathPrefixes', 'Convert-RequirementIdToTestFilterToken'
)
foreach ($name in $functions) {
    $definition = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name
    })
    if ($definition.Count -ne 1) { throw "Expected one definition for $name." }
    Set-Item -Path "Function:script:$name" -Value $definition[0].Body.GetScriptBlock()
}

function Assert-Catalog([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw $Message }
}

$transport = 'remaining-hard-gap-programs'
$templates = @(Get-LaneTemplateDefinitions)
function New-CompletedProgress {
    $progress = New-OrchestrationState
    $progress.completed_lane_ids = @($templates.lane_id)
    return $progress
}

function Get-CatalogResult($Progress, [object[]] $Requirements = @(), [string[]] $Gaps = @()) {
    $before = $Progress | ConvertTo-Json -Depth 8 -Compress
    $parameters = @{
        RepoRoot = $PSScriptRoot
        TargetBranch = 'main'
        TriageJson = [pscustomobject]@{ requirements = $Requirements }
        OpenGapIds = $Gaps
        StateObject = $Progress
        PlannerModel = 'unused'
        PlannerReasoningEffort = 'unused'
        WorkerModel = 'unused'
        WorkerReasoningEffort = 'unused'
    }
    $result = New-LaneCatalog @parameters
    Assert-Catalog ($before -ceq ($Progress | ConvertTo-Json -Depth 8 -Compress)) 'Catalog changed the caller progress record.'
    return $result
}

function Test-Prerequisites {
    $result = Get-CatalogResult (New-OrchestrationState)
    $lane = $result.lanes | Where-Object lane_id -EQ $transport
    Assert-Catalog ($lane.status -eq 'blocked_prerequisite') 'Transport work needs its prerequisite.'
    Assert-Catalog ($lane.status_reason.Contains('runtime-backbone')) 'Missing prerequisite was not identified.'
}

function Test-Recommendation {
    $state = New-CompletedProgress
    $result = Get-CatalogResult $state
    Assert-Catalog ($result.recommended_lane_id -eq $transport) 'Repeatable transport work should still be eligible.'
    $backbone = $result.lanes | Where-Object lane_id -EQ 'runtime-backbone'
    Assert-Catalog ($backbone.status -eq 'completed') 'Completed nonrepeatable work was reopened.'
    $state.completed_lane_ids = @()
    $fresh = Get-CatalogResult $state
    $first = $fresh.lanes | Where-Object status -EQ 'eligible' | Select-Object -First 1
    Assert-Catalog ($fresh.recommended_lane_id -eq $first.lane_id) 'Selection changed declared order.'
}

function Test-BlockedWork {
    $state = New-CompletedProgress
    $state.active_lane = [pscustomobject]@{ lane_id = $transport }
    $active = Get-CatalogResult $state
    Assert-Catalog (($active.lanes | Where-Object lane_id -EQ $transport).status -eq 'active' -and
        $active.recommended_lane_id -ne $transport) 'Active work was reassigned.'
    $state.active_lane = $null
    $state.blocked_lanes = @([pscustomobject]@{ lane_id = $transport; reason = 'awaiting external evidence' })
    $blocked = Get-CatalogResult $state
    $record = $blocked.lanes | Where-Object lane_id -EQ $transport
    Assert-Catalog ($record.status -eq 'blocked_manual' -and $record.status_reason -eq 'awaiting external evidence' -and
        $blocked.recommended_lane_id -ne $transport) 'The manual block or its reason was lost.'
}

function Test-GeneratedWork {
    $state = New-CompletedProgress
    $candidate = @{
        requirement_id = 'REQ-QUIC-RFC9000-0856'
        title = 'Minimum path size'
        state = 'uncovered_unblocked'
        rfc = 'RFC9000'
        section_prefix = 'S14'
    }
    $requirements = @([pscustomobject]$candidate)
    foreach ($field in 'requirement_id', 'rfc', 'section_prefix', 'state') {
        $invalid = $candidate.Clone()
        $invalid[$field] = if ($field -eq 'state') { 'covered' } else { ' ' }
        $requirements += [pscustomobject]$invalid
    }
    $planned = Get-CatalogResult $state $requirements
    $generated = @($planned.lanes | Where-Object lane_id -Like 'backlog-*')
    Assert-Catalog ($generated.Count -eq 1 -and $generated[0].requirement_families.Count -eq 1 -and
        $generated[0].requirement_families[0] -eq $candidate.requirement_id) 'Unexpected backlog inputs.'
    Assert-Catalog ($planned.recommended_lane_id -eq $transport) 'Generated work displaced maintained work.'
    $gated = Get-CatalogResult $state $requirements @('9000-14-pmtu-discovery')
    Assert-Catalog (@($gated.lanes | Where-Object lane_id -Like 'backlog-*').Count -eq 0) 'Strategic gap allowed backlog generation.'
}

function Test-NoRecommendation {
    $state = New-CompletedProgress
    $state.blocked_lanes = @($templates | Where-Object repeatable | ForEach-Object {
        [pscustomobject]@{ lane_id = $_.lane_id; reason = 'no eligible work' }
    })
    $catalog = Get-CatalogResult $state
    Assert-Catalog (@($catalog.lanes | Where-Object status -EQ 'eligible').Count -eq 0) 'Expected no eligible work.'
    Assert-Catalog ($catalog.recommended_lane_id -ceq '') 'Unexpected fallback recommendation.'
}

foreach ($test in 'Test-Prerequisites', 'Test-Recommendation', 'Test-BlockedWork', 'Test-GeneratedWork', 'Test-NoRecommendation') {
    & $test
    Write-Output "Passed $test"
}
