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
$probe=Join-Path $PSScriptRoot 'Public_Browser_Persistence.html'
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $probe).Hash.ToLowerInvariant() -ne '410c1762fdd78ed08283014fc61722fdcb2eab620ade3a55aacc841a411da789') {throw 'Exact reviewed public diagnostic mismatch'}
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
$profile=Join-Path $env:RUNNER_TEMP "public-browser-$id";$inputDir=$null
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
 if(Test-Path -LiteralPath $profile){throw 'Unexpected existing public profile path'}
 $inputDir=Join-Path $env:RUNNER_TEMP "public-browser-input-$id"
 $null=New-Item -ItemType Directory -Path $inputDir
 $inputFile=Join-Path $inputDir 'public-input.bin'
 [IO.File]::WriteAllBytes($inputFile,[byte[]](0..31))
 $inputHash=(Get-FileHash -Algorithm SHA256 -LiteralPath $inputFile).Hash.ToLowerInvariant()
 $uri=([Uri]([IO.Path]::GetFullPath($probe))).AbsoluteUri
 if(-not $uri.StartsWith('file:///')){throw 'Expected local file; no application web server'}
 $cap=@{capabilities=@{alwaysMatch=@{browserName='MicrosoftEdge';'ms:edgeOptions'=@{binary=$edge;args=@('--headless=new',"--user-data-dir=$profile",'--no-first-run','--no-default-browser-check')}}}}|ConvertTo-Json -Depth 8 -Compress
 $r1=$null
 foreach($phase in @('write','read')){
  $response=Invoke-RestMethod -Uri "$base/session" -Method Post -ContentType 'application/json' -Body $cap -TimeoutSec 30
  $session=$response.value.sessionId;if(-not $session){throw 'Exact local browser session not created'}
  $null=Invoke-RestMethod -Uri "$base/session/$session/url" -Method Post -ContentType 'application/json' -Body (@{url="$uri#$phase"}|ConvertTo-Json -Compress) -TimeoutSec 20
  $actualUrl=(Invoke-RestMethod -Uri "$base/session/$session/url" -TimeoutSec 3).value
  if($actualUrl -cne "$uri#$phase"){throw 'Unexpected local document origin'}
  $liveProfile=@(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object {$_.CommandLine -and $_.CommandLine.Contains($profile)})
  if($liveProfile.Count -eq 0){throw 'No exact explicit profile browser process witness'}
  if($phase -eq 'write'){
   $elRes=Invoke-RestMethod -Uri "$base/session/$session/element" -Method Post -ContentType 'application/json' -Body (@{using='css selector';value='#fixture'}|ConvertTo-Json -Compress) -TimeoutSec 5
   $el=$elRes.value.'element-6066-11e4-a52e-4f735466cecf'
   if(-not $el){throw 'No exact local file input'}
   $null=Invoke-RestMethod -Uri "$base/session/$session/element/$el/value" -Method Post -ContentType 'application/json' -Body (@{text=$inputFile}|ConvertTo-Json -Compress) -TimeoutSec 10
  }
  $body=@{script="return document.getElementById('result')?.textContent || '';";args=@()}|ConvertTo-Json -Compress
  $data=$null
  for($i=0;$i -lt 60;$i++){
   $r=Invoke-RestMethod -Uri "$base/session/$session/execute/sync" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 3
   if([string]$r.value -match '^\{'){$data=$r.value|ConvertFrom-Json;break}
   Start-Sleep -Milliseconds 200
  }
  if(-not $data){throw 'Exact storage result missing'}
  Write-Host "PUBLIC_PROFILE_PHASE_$phase $($data|ConvertTo-Json -Compress -Depth 8)"
  if($data.phase -ne $phase -or -not $data.fileScheme -or -not $data.secure){throw 'Local browser persistence phase refused'}
  foreach($v in @($data.local,$data.indexed)){
   if(-not $v -or $v.marker -ne 'public-only-restart-qualification-v1' -or $v.sha256 -cne $inputHash -or $v.bytes -ne 32){throw 'Exact synthetic persisted record differs'}
  }
  if($phase -eq 'write'){
   if($data.value.sha256 -cne $inputHash -or $data.value.bytes -ne 32){throw 'Exact file selection bytes differ'}
   $r1=$data
  }elseif($r1.opfs.available -and (-not $data.opfs.available -or $data.opfs.value.sha256 -cne $inputHash)){throw 'Available OPFS did not preserve exact record'}
  $null=Invoke-RestMethod -Uri "$base/session/$session" -Method Delete -TimeoutSec 10;$session=$null
  for($i=0;$i -lt 30;$i++){
   $live=@(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object {$_.CommandLine -and $_.CommandLine.Contains($profile)})
   if($live.Count -eq 0){break};Start-Sleep -Milliseconds 200
  }
  if($live.Count -ne 0){throw 'Exact browser profile remains active; no restart'}
  if(-not (Test-Path -LiteralPath (Join-Path $profile 'Default') -PathType Container)){throw 'Exact selected profile files missing'}
  Write-Host "PUBLIC_PROFILE_CLEAN_SESSION_$phase"
 }
 Write-Host 'PUBLIC_LOCAL_FILE_INPUT_AND_PERSISTENCE_RESTART_PASS'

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
 if($inputDir -and (Test-Path -LiteralPath $inputDir)){try{Remove-Item -LiteralPath $inputDir -Recurse -Force}catch{$clean=$false}}
 if(-not $clean){throw 'Browser shutdown or scratch/rule restoration not independently confirmed'}
 Write-Host 'PUBLIC_BROWSER_SESSION_EXIT_AND_RULE_RESTORATION_VERIFIED'
}
