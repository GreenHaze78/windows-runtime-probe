# Generic public browser capability only; no private application or data.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_REPOSITORY -ne 'GreenHaze78/windows-runtime-probe' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -notin @('X64','ARM64')) { throw 'Expected exact public standard Windows runner' }
$os=Get-CimInstance Win32_OperatingSystem
if ($os.FreePhysicalMemory -lt 4GB/1KB) { throw 'Insufficient available public runner RAM' }
$disk=Get-Item -LiteralPath $env:RUNNER_TEMP
$free=(Get-PSDrive -Name $disk.PSDrive.Name).Free
if ($free -lt 2GB) { throw 'Insufficient public runner storage' }
Write-Host "PUBLIC_BROWSER_RESOURCE RAM_KIB=$($os.FreePhysicalMemory) STORAGE_BYTES=$free RUNNER_ARCH=$env:RUNNER_ARCH"
$probe=Join-Path $PSScriptRoot 'Browser_Local_Capability_Probe.html'
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $probe).Hash.ToLowerInvariant() -ne '043347205a427c5dd49a2463b8cf506dbe82697c1329e18902cc280b12fbe69c') {throw 'Exact reviewed public diagnostic mismatch'}
$browserCandidates=@()
foreach($root in @(${env:ProgramFiles(x86)},$env:ProgramFiles)) {if ($root) {$browserCandidates+=Join-Path $root 'Microsoft\Edge\Application\msedge.exe'}}
$edge=$browserCandidates | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
if (-not $edge) {throw 'Preinstalled Edge unavailable; no download'}
$driverCommand=Get-Command msedgedriver.exe -ErrorAction SilentlyContinue
$driver=$null
if ($driverCommand) {$driver=$driverCommand.Source}
elseif ((Test-Path Env:EDGEWEBDRIVER) -and (Test-Path -LiteralPath (Join-Path $env:EDGEWEBDRIVER 'msedgedriver.exe') -PathType Leaf)) {$driver=Join-Path $env:EDGEWEBDRIVER 'msedgedriver.exe'}
if (-not $driver) {throw 'Preinstalled EdgeDriver unavailable; no download'}
function Machine($path) {
 $file=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try {
  $reader=[IO.BinaryReader]::new($file)
  if ($reader.ReadUInt16() -ne 0x5a4d) {throw 'Expected PE MZ image'}
  $file.Position=0x3c;$off=$reader.ReadUInt32();if ($off -gt $file.Length-6) {throw 'Bad PE extent'}
  $file.Position=$off;if ($reader.ReadUInt32() -ne 0x4550) {throw 'Expected PE signature'}
  return ('0x{0:x4}' -f $reader.ReadUInt16())
 } finally {$file.Dispose()}
}
foreach ($bin in @($edge,$driver)) {
 $s=Get-AuthenticodeSignature -LiteralPath $bin
 if ($s.Status -ne 'Valid' -or -not $s.SignerCertificate -or $s.SignerCertificate.Subject -notmatch '(?i)Microsoft Corporation') {throw 'Preinstalled Microsoft browser/driver publisher verification failed'}
 $machine=Machine $bin
 Write-Host "PUBLIC_BROWSER_BINARY $([IO.Path]::GetFileName($bin)) MACHINE=$machine SHA256=$((Get-FileHash -LiteralPath $bin -Algorithm SHA256).Hash.ToLowerInvariant()) PRODUCT=$((Get-Item -LiteralPath $bin).VersionInfo.ProductVersion) PUBLISHER=$($s.SignerCertificate.Subject)"
 if ($bin -eq $edge -and ($env:RUNNER_ARCH -eq 'X64' -and $machine -ne '0x8664')) {throw 'x64 runner browser not native x64'}
 if ($bin -eq $edge -and ($env:RUNNER_ARCH -eq 'ARM64' -and $machine -notin @('0xaa64','0xa641','0xa64e'))) {throw 'ARM runner browser not ARM64/ARM64EC/ARM64X'}
}
$id=[Guid]::NewGuid().ToString('N')
$profile=Join-Path $env:RUNNER_TEMP "public-browser-$id"
$rule="public-browser-outbound-block-$id";$proc=$null;$session=$null;$ruleMade=$false;$clean=$true
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
try {$listener.Start();$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port} finally {$listener.Stop()}
$base="http://127.0.0.1:$port"
try {
 # Only add a temporary deny rule in this disposable, approved public runner.
 $null=New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Program $edge -Action Block -Enabled True -Profile Any
 $ruleMade=$true
 $actual=Get-NetFirewallRule -Name $rule
 $filter=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $actual
 if ("$($actual.Action)" -ne 'Block' -or "$($actual.Direction)" -ne 'Outbound' -or "$($actual.Enabled)" -ne 'True' -or $filter.Program -ine $edge) {throw 'Process-specific outbound restriction not confirmed'}
 if ((Get-NetFirewallProfile | Where-Object {$_.Enabled -ne 'True'} | Measure-Object).Count) {throw 'Firewall not entirely enabled; no policy changes'}
 Write-Host 'PUBLIC_EDGE_EXECUTABLE_OUTBOUND_BLOCK_READBACK'
 $proc=Start-Process -FilePath $driver -ArgumentList @("--port=$port",'--allowed-ips=127.0.0.1') -PassThru -RedirectStandardOutput (Join-Path $env:RUNNER_TEMP "public-edge-$id-out.log") -RedirectStandardError (Join-Path $env:RUNNER_TEMP "public-edge-$id-err.log")
 $ready=$false
 for($i=0;$i -lt 40;$i++){if($proc.HasExited){throw 'EdgeDriver exited before handshake'};try{$status=Invoke-RestMethod -Uri "$base/status" -TimeoutSec 2;if($status.value.ready){$ready=$true;break}}catch{};Start-Sleep -Milliseconds 200}
 if(-not $ready){throw 'EdgeDriver local handshake timeout'}
 $cap=@{capabilities=@{alwaysMatch=@{browserName='MicrosoftEdge';'ms:edgeOptions'=@{binary=$edge;args=@('--headless=new',"--user-data-dir=$profile",'--no-first-run','--no-default-browser-check')}}}}|ConvertTo-Json -Depth 8 -Compress
 $response=Invoke-RestMethod -Uri "$base/session" -Method Post -ContentType 'application/json' -Body $cap -TimeoutSec 30
 $session=$response.value.sessionId;if(-not $session){throw 'EdgeDriver did not create an exact session'}
 $uri=([Uri]([IO.Path]::GetFullPath($probe))).AbsoluteUri
 if(-not $uri.StartsWith('file:///')){throw 'Expected local HTML file URL; no content server'}
 $null=Invoke-RestMethod -Uri "$base/session/$session/url" -Method Post -ContentType 'application/json' -Body (@{url=$uri}|ConvertTo-Json -Compress) -TimeoutSec 20
 $body=@{script="return document.getElementById('result')?.textContent || '';";args=@()}|ConvertTo-Json -Compress
 $text=''
 for($i=0;$i -lt 50;$i++){
  $result=Invoke-RestMethod -Uri "$base/session/$session/execute/sync" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 3
  $text=[string]$result.value
  if($text -match 'Blob worker \+ named File \+ Wasm:' -or $text -match 'Blocked:'){break}
  Start-Sleep -Milliseconds 200
 }
 Write-Host "PUBLIC_EXACT_BROWSER_DIAGNOSTIC_RESULT_BEGIN`n$text`nPUBLIC_EXACT_BROWSER_DIAGNOSTIC_RESULT_END"
 if($text -notmatch 'Origin: file:' -or $text -notmatch '"name":"sample\.bin","bytes":"1,2,3","wasm":true' -or $text -match 'Blocked:'){throw 'Exact local browser capability probe failed'}
 Write-Host 'PUBLIC_EXACT_LOCAL_FILE_BROWSER_CAPABILITY_PASS'
} finally {
 try {
   if($session){$null=Invoke-RestMethod -Uri "$base/session/$session" -Method Delete -TimeoutSec 10;$session=$null}
 }catch{$clean=$false;Write-Host 'PUBLIC_BROWSER_SESSION_CLOSE_UNCONFIRMED'}
 if($proc -and -not $proc.HasExited){try{Stop-Process -Id $proc.Id; if(-not $proc.WaitForExit(5000)){$clean=$false}}catch{$clean=$false}}
 # Verify unique disposable profile browser process shutdown; never kill any unrelated process.
 for($i=0;$i -lt 30;$i++){
  $live=@(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object {$_.CommandLine -and $_.CommandLine.Contains($profile)})
  if($live.Count -eq 0){break};Start-Sleep -Milliseconds 200
 }
 if($live.Count -gt 0){$clean=$false;Write-Host "PUBLIC_BROWSER_PROFILE_PROCESS_REMAINS=$($live.Count)"}
 if($ruleMade){Remove-NetFirewallRule -Name $rule;if(Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue){$clean=$false}}
 if(Test-Path -LiteralPath $profile){try{Remove-Item -LiteralPath $profile -Recurse -Force}catch{$clean=$false}}
 if(-not $clean){throw 'Browser shutdown or scratch/rule restoration not independently confirmed'}
 Write-Host 'PUBLIC_BROWSER_SESSION_EXIT_AND_RULE_RESTORATION_VERIFIED'
}
