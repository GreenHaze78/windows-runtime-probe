$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ProgressPreference='SilentlyContinue'
if ($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64') {throw 'Expected native standard x64 Windows runner'}
$os=Get-CimInstance Win32_OperatingSystem
$system=Get-CimInstance Win32_ComputerSystem
Write-Host "OS=$($os.Caption); build=$($os.BuildNumber); RAM=$($system.TotalPhysicalMemory); available=$([int64]$os.FreePhysicalMemory*1024); CPUs=$($system.NumberOfLogicalProcessors)"
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) {throw 'Installed locator unavailable'}
$sig=Get-AuthenticodeSignature -LiteralPath $vswhere
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {throw 'Untrusted locator'}
$rowsRaw=& $vswhere -latest -products '*' -format json
if ($LASTEXITCODE -ne 0) {throw 'Locator failed'}
$rows=@(($rowsRaw -join "`n") | ConvertFrom-Json)
if ($rows.Count -ne 1) {throw 'Expected one existing VS instance'}
$vs=$rows[0]
if ($vs.instanceId -notmatch '^[a-fA-F0-9]{8,32}$') {throw 'Unexpected instance metadata'}
$root=Join-Path $vs.installationPath 'VC/Redist/MSVC/14.52.37025'
if (!(Test-Path -LiteralPath $root -PathType Container)) {throw 'Exact qualified redist unavailable'}
$pins=@{
 'msvcp140.dll'='59d325227321d52b9a523ea401ce6787a5d59f78229a0ff3a6f124e5d3445685'
 'msvcp140_1.dll'='1c6522f4d005539109aa040f063659704bfda94a224142f50942573cfbcf7ec9'
 'msvcp140_atomic_wait.dll'='8b10c6bd4c3c427ce7c8be96ef0fef0f8187bc236962be62a03caef834b37dcd'
}
foreach($name in $pins.Keys){
 $found=@(Get-ChildItem -LiteralPath (Join-Path $root 'x64') -Recurse -File -Filter $name | Where-Object {(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -eq $pins[$name]})
 if ($found.Count -ne 1) {throw "Exact x64 redist identity not unique: $name"}
 $f=$found[0];$auth=Get-AuthenticodeSignature -LiteralPath $f.FullName
 if ($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {throw 'Unexpected redist publisher'}
 # Only public version, byte count and content hash. No runner paths or instance identifiers.
 Write-Host ('PUBLIC_REDIST_FILE '+(@{name=$name;bytes=$f.Length;sha256=$pins[$name];version=$f.VersionInfo.FileVersion;signer=$auth.SignerCertificate.Subject}|ConvertTo-Json -Compress))
}
$instance=Join-Path $env:ProgramData ('Microsoft/VisualStudio/Packages/_Instances/'+$vs.instanceId)
$catalog=Join-Path $instance 'catalog.json'
if (!(Test-Path -LiteralPath $catalog -PathType Leaf)) {throw 'Installed catalog metadata unavailable'}
$item=Get-Item -LiteralPath $catalog
if ($item.Length -gt 100MB) {throw 'Catalog outside bound'}
$c=Get-Content -LiteralPath $catalog -Raw | ConvertFrom-Json -Depth 100
$selected=@($c.packages | Where-Object {
 $_.id -match '^(Microsoft\.VC\.|Microsoft\.VisualCpp\.|Microsoft\.VC14)' -and $_.id -match '(CRT|Redist)' -and
 ($_.id -match '14\.52' -or $_.version -match '14\.52\.37025')
})
$count=0
foreach($pkg in $selected){
 $fields=@($pkg.PSObject.Properties.Name)
 if ('payloads' -notin $fields -or !$pkg.payloads) {continue}
 foreach($payload in $pkg.payloads){
  if ($payload.url -notmatch '^https://download\.visualstudio\.microsoft\.com/' -or
      $payload.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $payload.size -lt 1 -or
      $payload.fileName -notmatch '^[A-Za-z0-9_./-]{1,180}$') {continue}
  $out=@{id=$pkg.id;version=$pkg.version;fileName=$payload.fileName;url=$payload.url;sha256=$payload.sha256;size=$payload.size}
  if ('chip' -in $fields) {$out.chip=$pkg.chip}
  if ('type' -in $fields) {$out.type=$pkg.type}
  Write-Host ('PUBLIC_REDIST_PACKAGE '+($out|ConvertTo-Json -Compress))
  $count++
  if ($count -gt 120) {throw 'Unbounded redist package candidate list'}
 }
}
if ($count -eq 0) {throw 'No public redist package candidates in installed catalog'}
Write-Host "PUBLIC_REDIST_METADATA_COUNT $count"
