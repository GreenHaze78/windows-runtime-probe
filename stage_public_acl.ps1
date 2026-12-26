# Generic public synthetic only; exact previously-qualified official portable Python.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if ($env:GITHUB_REPOSITORY -ne 'GreenHaze78/windows-runtime-probe' -or $env:RUNNER_OS -ne 'Windows') {throw 'Exact public runner required'}
if ($env:RUNNER_ARCH -eq 'X64'){$arch='amd64';$size=12663205;$pin='52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964';$machine=0x8664}
elseif ($env:RUNNER_ARCH -eq 'ARM64'){$arch='arm64';$size=12007005;$pin='e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e';$machine=0xaa64}
else {throw 'Exact architecture required'}
$os=Get-CimInstance Win32_OperatingSystem
$free=(Get-PSDrive -Name (Get-Item -LiteralPath $env:RUNNER_TEMP).PSDrive.Name).Free
if($os.FreePhysicalMemory -lt 2GB/1KB -or $free -lt 1GB){throw 'Public runner resource floor'}
Write-Host "PUBLIC_ACL_RESOURCE RAM_KIB=$($os.FreePhysicalMemory) DISK_BYTES=$free NATIVE=$env:RUNNER_ARCH"
$root=Join-Path $env:RUNNER_TEMP ('public-acl-transaction-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $root
$rule='public-acl-python-outbound-'+[Guid]::NewGuid().ToString('N');$ruleMade=$false;$rule2Made=$false;$rule2=$rule+'-target'
function Machine($path) {
 $f=[IO.File]::OpenRead($path);try{$r=[IO.BinaryReader]::new($f);if($r.ReadUInt16() -ne 0x5a4d){throw 'PE MZ expected'};$f.Position=0x3c;$off=$r.ReadUInt32();if($off -gt $f.Length-6){throw 'PE extent'};$f.Position=$off;if($r.ReadUInt32() -ne 0x4550){throw 'PE signature'};return $r.ReadUInt16()}finally{$f.Dispose()}
}
try {
 $zip=Join-Path $root "python-3.14.11-embed-$arch.zip"
 Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-$arch.zip" -OutFile $zip -MaximumRedirection 0 -TimeoutSec 60
 if((Get-Item -LiteralPath $zip).Length -ne $size -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $pin){throw 'Exact previously authenticated portable Python differs'}
 $pyDir=Join-Path $root 'python'
 Expand-Archive -LiteralPath $zip -DestinationPath $pyDir
 $debug=Join-Path $pyDir '_remote_debugging.pyd';if(Test-Path -LiteralPath $debug){Remove-Item -LiteralPath $debug}
 if($arch -eq 'arm64'){$hybrid=Join-Path $pyDir 'vcruntime140_1.dll';if(Test-Path -LiteralPath $hybrid){Remove-Item -LiteralPath $hybrid}}
 foreach($image in Get-ChildItem -LiteralPath $pyDir -File | Where-Object {$_.Extension -in @('.exe','.dll','.pyd')}) {
  $sig=Get-AuthenticodeSignature -LiteralPath $image.FullName
  if((Machine $image.FullName) -ne $machine -or $sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation|Microsoft Corporation') {throw "Unexpected Python publisher/architecture: $($image.Name)"}
 }
 $py=Join-Path $pyDir 'python.exe'
 $null=New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Program $py -Action Block -Enabled True -Profile Any
 $ruleMade=$true
 $actual=Get-NetFirewallRule -Name $rule;$flt=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $actual
 if ("$($actual.Action)" -ne 'Block' -or "$($actual.Direction)" -ne 'Outbound' -or "$($actual.Enabled)" -ne 'True' -or $flt.Program -ine $py -or (Get-NetFirewallProfile | Where-Object {$_.Enabled -ne 'True'} | Measure-Object).Count) {throw 'Exact temporary executable outbound restriction refused'}
 Write-Host 'PUBLIC_ACL_PARENT_OUTBOUND_BLOCK_READBACK'
 & $py -I -S -B -c "import sys,ctypes,platform; assert sys.version_info[:3]==(3,14,11) and sys.flags.isolated and sys.flags.no_site; print(platform.machine())"
 if($LASTEXITCODE -ne 0){throw 'Exact local interpreter check failed'}
 $target=Join-Path $root 'fresh-protected-target';$receipt=Join-Path $root 'public-preparation-receipt.json'
 $out=& $py -I -S -B (Join-Path $PSScriptRoot 'public_acl_lease.py') prepare $pyDir $target $receipt
 if($LASTEXITCODE -ne 0){throw 'Public native preparation failed'}
 $out | Write-Host
 $reported=@($out | Where-Object {$_ -match '^PUBLIC_PREPARATION_RECEIPT_SHA256=[0-9a-f]{64}$'})
 if($reported.Count -ne 1){throw 'Exact preparation receipt output missing'}
 $pin2=$reported[0].Split('=')[1]
 if((Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash.ToLowerInvariant() -ne $pin2){throw 'Independent receipt digest mismatch'}
 foreach($image in Get-ChildItem -LiteralPath $target -File | Where-Object {$_.Extension -in @('.exe','.dll','.pyd')}) {
  $sig=Get-AuthenticodeSignature -LiteralPath $image.FullName
  if((Machine $image.FullName) -ne $machine -or $sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation|Microsoft Corporation') {throw 'New target native provenance differs'}
 }
 $targetPy=Join-Path $target 'python.exe'
 $null=New-NetFirewallRule -Name $rule2 -DisplayName $rule2 -Direction Outbound -Program $targetPy -Action Block -Enabled True -Profile Any
 $rule2Made=$true
 $actual2=Get-NetFirewallRule -Name $rule2;$flt2=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $actual2
 if ("$($actual2.Action)" -ne 'Block' -or "$($actual2.Direction)" -ne 'Outbound' -or "$($actual2.Enabled)" -ne 'True' -or $flt2.Program -ine $targetPy -or (Get-NetFirewallProfile | Where-Object {$_.Enabled -ne 'True'} | Measure-Object).Count) {throw 'Exact target process outbound restriction refused'}
 Write-Host 'PUBLIC_TARGET_OUTBOUND_BLOCK_READBACK'
 & $targetPy -I -S -B (Join-Path $PSScriptRoot 'public_acl_lease.py') verify $pyDir $target $receipt $pin2
 if($LASTEXITCODE -ne 0){throw 'Public exact target handoff proof failed'}
} finally {
 if($rule2Made){Remove-NetFirewallRule -Name $rule2;if(Get-NetFirewallRule -Name $rule2 -ErrorAction SilentlyContinue){throw 'Target temporary outbound rule restoration failed'}}
 if($ruleMade){Remove-NetFirewallRule -Name $rule;if(Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue){throw 'Temporary outbound rule restoration failed'}}
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
 if(Test-Path -LiteralPath $root){throw 'Disposable scratch not removed'}
}
