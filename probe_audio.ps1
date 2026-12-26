# Generic public local audio capability only; no private application or data.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_REPOSITORY -ne 'GreenHaze78/windows-runtime-probe' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -notin @('X64','ARM64')) { throw 'Expected exact public standard Windows runner' }
$os=Get-CimInstance Win32_OperatingSystem
if ($os.FreePhysicalMemory -lt 4GB/1KB) { throw 'Insufficient available public runner RAM' }
$disk=Get-Item -LiteralPath $env:RUNNER_TEMP
$free=(Get-PSDrive -Name $disk.PSDrive.Name).Free
if ($free -lt 2GB) { throw 'Insufficient public runner storage' }
Write-Host "PUBLIC_BROWSER_RESOURCE RAM_KIB=$($os.FreePhysicalMemory) STORAGE_BYTES=$free RUNNER_ARCH=$env:RUNNER_ARCH"
$pins=@{'audio.html'='48bcbd91106714f6121b631259520d0296e4560daf4318bd5b054576a239a711';'audio_probe.js'='333aee23d505158d87bb6b9ef10544de08888cab6c68e749a24881e6726f7e12';'probe_worklet.js'='39254619d6929173adf00d07d7f90fcac306ed6c7e20f3ad63adceea828410a2'}
foreach($name in $pins.Keys) {if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot $name)).Hash.ToLowerInvariant() -ne $pins[$name]) {throw 'Exact generic audio diagnostic mismatch'}}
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
$rule="public-browser-outbound-block-$id";$proc=$null;$session=$null;$ruleMade=$false;$clean=$true;$contentListener=$null;$contentJob=$null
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

 # Exact public local content server only. No remote URLs or private files.
 $contentListener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
 $contentListener.Start()
 $contentPort=([Net.IPEndPoint]$contentListener.LocalEndpoint).Port
 if(-not (Get-Command Start-ThreadJob -ErrorAction SilentlyContinue)){throw 'Existing thread-job capability unavailable; no installation'}
 $contentJob=Start-ThreadJob -ArgumentList $contentListener,$PSScriptRoot,$contentPort -ScriptBlock {
   param($listener,$root,$port)
   $ErrorActionPreference='Stop'
   $routes=@{'/audio.html'=@('audio.html','text/html; charset=utf-8');'/audio_probe.js'=@('audio_probe.js','text/javascript; charset=utf-8');'/probe_worklet.js'=@('probe_worklet.js','text/javascript; charset=utf-8')}
   while($true){
    try{$client=$listener.AcceptTcpClient()}catch{break}
    try{
     $client.ReceiveTimeout=3000;$client.SendTimeout=3000;$stream=$client.GetStream()
     $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::ASCII,$false,1024,$true)
     $line=$reader.ReadLine();$hostCount=0;$hostOK=$false;$length=0
     for($n=0;$n -lt 64;$n++){
      $h=$reader.ReadLine();if($null -eq $h){break};if($h -eq ''){break}
      $length+=$h.Length;if($length -gt 8192){break}
      if($h -match '^Host:\s*(.*)$'){$hostCount++;$hostOK=$Matches[1] -ceq "127.0.0.1:$port"}
     }
     $m=[regex]::Match([string]$line,'^GET (/[a-z_.]+) HTTP/1\.[01]$')
     if($m.Success -and $hostCount -eq 1 -and $hostOK -and $routes.ContainsKey($m.Groups[1].Value)){
      $row=$routes[$m.Groups[1].Value];$data=[IO.File]::ReadAllBytes((Join-Path $root $row[0]))
      $head="HTTP/1.1 200 OK`r`nContent-Type: $($row[1])`r`nContent-Length: $($data.Length)`r`nCache-Control: no-store`r`nContent-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; worker-src 'self'; media-src 'self' blob:; base-uri 'none'; form-action 'none'; object-src 'none'`r`nPermissions-Policy: microphone=(self), camera=()`r`nX-Content-Type-Options: nosniff`r`nConnection: close`r`n`r`n"
     } else {$data=[byte[]]::new(0);$head="HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"}
     $bytes=[Text.Encoding]::ASCII.GetBytes($head);$stream.Write($bytes,0,$bytes.Length);if($data.Length){$stream.Write($data,0,$data.Length)}
    } catch {} finally {$client.Dispose()}
   }
 }
 $uri="http://127.0.0.1:$contentPort/audio.html"
 $null=Invoke-RestMethod -Uri "$base/session/$session/url" -Method Post -ContentType 'application/json' -Body (@{url=$uri}|ConvertTo-Json -Compress) -TimeoutSec 20
 $body=@{script="return document.getElementById('result')?.textContent || '';";args=@()}|ConvertTo-Json -Compress
 $text=''
 for($i=0;$i -lt 100;$i++){
  $result=Invoke-RestMethod -Uri "$base/session/$session/execute/sync" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 3
  $text=[string]$result.value
  if($text.StartsWith('{')){break};Start-Sleep -Milliseconds 200
 }
 Write-Host "PUBLIC_GENERIC_AUDIO_RESULT_BEGIN`n$text`nPUBLIC_GENERIC_AUDIO_RESULT_END"
 $result=$text|ConvertFrom-Json
 if(-not $result.secureContext -or -not $result.offlineWorklet -or @($result.rows).Count -ne 4 -or @($result.rows|Where-Object {-not $_.pass}).Count -ne 0){throw 'Generic native browser synthetic audio worklet qualification failed'}
 Write-Host 'PUBLIC_LOCAL_AUDIO_WORKLET_FOUR_RATES_PASS'
} finally {
 try {
   if($session){$null=Invoke-RestMethod -Uri "$base/session/$session" -Method Delete -TimeoutSec 10;$session=$null}
 }catch{$clean=$false;Write-Host 'PUBLIC_BROWSER_SESSION_CLOSE_UNCONFIRMED'}
 if($contentListener){$contentListener.Stop()}
 if($contentJob){try{Wait-Job -Job $contentJob -Timeout 5|Out-Null;if($contentJob.State -ne 'Completed'){$clean=$false;Stop-Job -Job $contentJob};Remove-Job -Job $contentJob}catch{$clean=$false}}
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
