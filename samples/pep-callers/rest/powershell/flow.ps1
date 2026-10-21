# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-21
# Purpose: PEP caller sample in PowerShell (Windows PowerShell 5.1 and PowerShell 7) that sends AuthZEN evaluation requests to the PEP Agent.

# P1 REST 직접 호출 (PowerShell - Windows PowerShell 5.1·PowerShell 7, 모듈 설치 없음) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
# 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
#
#   $env:ZTOP_PEP_URL='http://127.0.0.1:8280'; $env:ZTOP_ID_TOKEN='…'; $env:ZTOP_ID_TOKEN_STEPUP='…'; $env:ZTOP_DEVICE_ID='…'
#   powershell -ExecutionPolicy Bypass -File flow.ps1        (PowerShell 7: pwsh -File flow.ps1)
#
# 실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
# 이 파일은 UTF-8(BOM)로 둔다: Windows PowerShell 5.1이 한글 문자열을 바르게 읽게.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

function Get-Env([string]$Name, [string]$Default = '') {
    $v = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrEmpty($v)) { $Default } else { $v }
}

$Pep = (Get-Env 'ZTOP_PEP_URL' 'http://127.0.0.1:8280').TrimEnd('/')
$Prefix = Get-Env 'ZTOP_RESOURCE_PREFIX' '/demo/pages/'
$Device = Get-Env 'ZTOP_DEVICE_ID'   # 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)

# subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP).
function Get-Sub([string]$Token) {
    $p = $Token.Split('.')
    if ($p.Count -lt 2) { return '' }
    $b = $p[1].Replace('-', '+').Replace('_', '/')
    $b = $b.PadRight($b.Length + (4 - $b.Length % 4) % 4, '=')
    try {
        $c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) | ConvertFrom-Json
        if ($c.PSObject.Properties['sub']) { [string]$c.sub } else { '' }
    } catch { '' }
}

function Invoke-Evaluation([string]$Token, [string]$Grade) {
    $props = @{ id_token = $Token }
    if ($Device) { $props.device_id = $Device }
    $body = @{
        subject  = @{ type = 'user'; id = (Get-Sub $Token); properties = $props }
        resource = @{ type = 'web_page'; id = $Prefix + $Grade; properties = @{ n2sf_grade = $Grade } }
        action   = @{ name = 'read' }
    } | ConvertTo-Json -Depth 5 -Compress
    Invoke-RestMethod -Method Post -Uri "$Pep/access/v1/evaluation" -ContentType 'application/json' -Body $body -TimeoutSec 5
}

function Get-List($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name] -and $null -ne $Object.$Name) { @($Object.$Name) } else { @() }
}

# 추가 인증 의무(step_up), 없으면 $null
function Get-StepUp($D) {
    Get-List $D.context 'obligations' | Where-Object { $_.type -eq 'step_up' } | Select-Object -First 1
}

function Show-Decision([string]$Label, $D) {
    $obl = @(Get-List $D.context 'obligations' | Where-Object { $_.type -ne 'step_up' } | ForEach-Object { $_.type })
    $step = Get-StepUp $D
    if ($D.decision) {
        $extra = if ($obl.Count -gt 0) { " (의무: $($obl -join ', '))" } else { '' }
        Write-Output "   $Label → 허용$extra"
    } elseif ($step) {
        Write-Output "   $Label → 추가 인증 필요: $($step.params.acr_values) ($($step.params.max_age)초 안 인증)"
    } else {
        Write-Output "   $Label → 거부 $((Get-List $D.context 'reason_codes') -join ',')"
    }
}

function Get-FakeToken([string]$Sub, [string]$Acr) {
    (Invoke-RestMethod -Uri "$Pep/fake/token?sub=$Sub&acr=$Acr" -TimeoutSec 5).id_token
}

try {
    $tok = Get-Env 'ZTOP_ID_TOKEN'
    $strong = Get-Env 'ZTOP_ID_TOKEN_STEPUP'
    if ((Get-Env 'ZTOP_FAKE') -eq '1') {
        $tok = Get-FakeToken 'u-1024' 'loa2'
        $strong = Get-FakeToken 'u-1024' 'loa3'
    }
    if (-not $tok) {
        [Console]::Error.WriteLine('ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다')
        exit 2
    }
    Write-Output 'K-ZTOP 호출 샘플 - P1 REST 직접 호출 (PowerShell)'
    Write-Output "① 인증: 사용자 $(Get-Sub $tok) 의 ID 토큰을 판단 요청에 넣습니다"
    Write-Output '② 권한 확인'
    $tokS = $tok   # ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
    foreach ($g in @(@('O', '공개(O)'), @('S', '민감(S)'), @('C', '기밀(C)'))) {
        $d = Invoke-Evaluation $tok $g[0]
        Show-Decision $g[1] $d
        if (-not $d.decision -and (Get-StepUp $d) -and $strong) {
            Write-Output '   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다'
            $again = Invoke-Evaluation $strong $g[0]
            Show-Decision $g[1] $again
            if ($g[0] -eq 'S' -and $again.decision) { $tokS = $strong }
        }
    }
    $wait = [int](Get-Env 'ZTOP_WAIT' '60')
    $first = Invoke-Evaluation $tokS 'S'
    Write-Output "③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 $($wait)초). 위험 신호가 오면 막힙니다"
    if (-not $first.decision) {
        Write-Output '   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)'
        exit 4
    }
    for ($i = 0; $i -lt $wait; $i++) {
        $d = Invoke-Evaluation $tokS 'S'
        if (-not $d.decision) {
            Show-Decision '민감(S)' $d
            exit 0
        }
        Start-Sleep -Seconds 1
    }
    Write-Output '   제한 시간 안에 차단되지 않았습니다'
    exit 3
} catch {
    [Console]::Error.WriteLine("판단 요청 실패: $($_.Exception.Message)")
    exit 1
}
