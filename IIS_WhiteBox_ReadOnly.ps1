param([string]$OutputPath = "$PWD\iis_audit.json")
$ErrorActionPreference = 'SilentlyContinue'
Import-Module WebAdministration
$findings = @()
function Add-Finding([string]$Title,[string]$Severity,[string]$Evidence,[string]$Remediation) { $script:findings += [pscustomobject]@{title=$Title;severity=$Severity;evidence=$Evidence;remediation=$Remediation} }
if (-not (Get-Module WebAdministration)) { Add-Finding 'IIS management unavailable' 'Bilgi' 'WebAdministration missing' 'Install IIS management tools.' }
$sites = @(Get-Website)
foreach ($site in $sites) {
  $bindings = @($site.Bindings.Collection | ForEach-Object { "$($_.protocol):$($_.bindingInformation)" })
  if ($bindings -match '^http:') { Add-Finding "HTTP binding: $($site.Name)" 'Bilgi' ($bindings -join ', ') 'Verify HTTPS redirect and HSTS; HTTP binding alone is not a vulnerability.' }
  $double = Get-WebConfigurationProperty -PSPath "IIS:\Sites\$($site.Name)" -Filter 'system.webServer/security/requestFiltering' -Name 'allowDoubleEscaping'
  if ($double.Value -eq $true) { Add-Finding "Double escaping: $($site.Name)" 'Orta' 'allowDoubleEscaping=True' 'Review necessity and disable when not required.' }
}
$pools = @(Get-ChildItem IIS:\AppPools)
foreach ($pool in $pools) {
  if ([string]$pool.processModel.identityType -eq 'LocalSystem') { Add-Finding "AppPool LocalSystem: $($pool.Name)" 'Yüksek' 'identityType=LocalSystem' 'Use least privilege ApplicationPoolIdentity or a restricted service identity.' }
}
$os = Get-CimInstance Win32_OperatingSystem
$report = [ordered]@{computer=$env:COMPUTERNAME;timestamp=(Get-Date).ToString('o');os=$os.Caption;build=$os.BuildNumber;sites=@($sites|Select-Object Name,State,PhysicalPath);appPools=@($pools|Select-Object Name,State);hotfixes=@(Get-HotFix|Sort-Object InstalledOn -Descending|Select-Object -First 10 HotFixID,InstalledOn);findings=$findings}
$report|ConvertTo-Json -Depth 8|Set-Content -Encoding UTF8 -Path $OutputPath
Write-Host "Read-only IIS report: $OutputPath"
