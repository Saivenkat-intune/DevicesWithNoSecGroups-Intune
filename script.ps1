<#
.SYNOPSIS
  Export Entra devices that are NOT members of any SECURITY group (transitively) to a CSV.

.PREREQS
  - PowerShell 7+ recommended (Windows PowerShell 5.1 also works)
  - Microsoft.Graph module
  - Delegated permissions: Device.Read.All + Group.Read.All (or Directory.Read.All)
    (Admin consent typically required)

.OUTPUT
  - CSV file containing devices with SecurityGroupCount = 0
#>

param(
  [string]$OutputPath = ".\Devices_NotInAnySecurityGroup.csv",
  [int]$BatchSize = 20,     # Graph $batch max is 20
  [int]$MaxRetries = 6
)

# --- Ensure Graph module ---
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
  Install-Module Microsoft.Graph -Scope CurrentUser -Force
}

Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

# --- Connect (interactive delegated) ---
# Recommended scopes so group objects return full properties
$scopes = @("Device.Read.All", "Group.Read.All")
Connect-MgGraph -Scopes $scopes -NoWelcome

# --- Helper: Graph request w/ basic retry/backoff ---
function Invoke-GraphWithRetry {
  param(
    [Parameter(Mandatory)] [ValidateSet("GET","POST")] [string]$Method,
    [Parameter(Mandatory)] [string]$Uri,
    [object]$Body = $null,
    [hashtable]$Headers = $null
  )

  $attempt = 0
  $delay = 2

  while ($true) {
    try {
      if ($Method -eq "GET") {
        return Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType PSObject
      } else {
        return Invoke-MgGraphRequest -Method POST -Uri $Uri -Headers $Headers -Body $Body -OutputType PSObject
      }
    }
    catch {
      $attempt++
      if ($attempt -gt $MaxRetries) { throw }

      # crude throttle/transient handling (429/503/504 often show as "TooManyRequests"/"ServiceUnavailable")
      Start-Sleep -Seconds $delay
      $delay = [Math]::Min($delay * 2, 60)
    }
  }
}

# --- 1) Get all devices (paged) ---
Write-Host "Fetching devices..." -ForegroundColor Cyan
$devices = New-Object System.Collections.Generic.List[object]

$uri = "https://graph.microsoft.com/v1.0/devices?`$select=id,displayName,deviceId,accountEnabled&`$top=999"
do {
  $resp = Invoke-GraphWithRetry -Method GET -Uri $uri
  foreach ($d in $resp.value) { $devices.Add($d) }
  $uri = $resp.'@odata.nextLink'
} while ($uri)

Write-Host ("Total devices: {0}" -f $devices.Count) -ForegroundColor Cyan

# --- 2) For each device, get transitive memberOf groups via $batch ---
Write-Host "Checking transitive security-group membership (batched)..." -ForegroundColor Cyan

$results = New-Object System.Collections.Generic.List[object]

for ($i = 0; $i -lt $devices.Count; $i += $BatchSize) {
  $end = [Math]::Min($i + $BatchSize - 1, $devices.Count - 1)
  $chunk = $devices[$i..$end]

  $reqs = @()
  $rid = 1
  foreach ($dev in $chunk) {
    $reqs += @{
      id     = "$rid"
      method = "GET"
      # cast to group to avoid AUs/roles; select securityEnabled so we can filter
      url    = "/devices/$($dev.id)/transitiveMemberOf/microsoft.graph.group?`$select=id,displayName,securityEnabled&`$top=999"
    }
    $rid++
  }

  $batchBody = @{ requests = $reqs } | ConvertTo-Json -Depth 10
  $batchResp = Invoke-GraphWithRetry -Method POST -Uri "https://graph.microsoft.com/v1.0/`$batch" -Body $batchBody -Headers @{
    "Content-Type" = "application/json"
  }

  foreach ($r in $batchResp.responses) {
    $dev = $chunk[[int]$r.id - 1]

    if ($r.status -ge 200 -and $r.status -lt 300) {
      $groups = @($r.body.value)

      # SECURITY groups only
      $secGroups = @($groups | Where-Object { $_.securityEnabled -eq $true })

      $results.Add([pscustomobject]@{
        DeviceObjectId      = $dev.id
        DeviceId            = $dev.deviceId
        DisplayName         = $dev.displayName
        AccountEnabled      = $dev.accountEnabled
        SecurityGroupCount  = $secGroups.Count
        SecurityGroupNames  = ($secGroups.displayName -join "; ")
      })
    }
    else {
      $results.Add([pscustomobject]@{
        DeviceObjectId      = $dev.id
        DeviceId            = $dev.deviceId
        DisplayName         = $dev.displayName
        AccountEnabled      = $dev.accountEnabled
        SecurityGroupCount  = $null
        SecurityGroupNames  = $null
        Error               = "BatchStatus=$($r.status)"
      })
    }
  }

  Write-Host ("Processed {0}/{1}" -f ($end+1), $devices.Count)
}

# --- 3) Export only devices with zero security group memberships ---
$unassigned = $results | Where-Object { $_.SecurityGroupCount -eq 0 }

Write-Host ("Devices in ZERO security groups: {0}" -f $unassigned.Count) -ForegroundColor Yellow
$unassigned | Sort-Object DisplayName | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host ("CSV written to: {0}" -f (Resolve-Path $OutputPath)) -ForegroundColor Green
