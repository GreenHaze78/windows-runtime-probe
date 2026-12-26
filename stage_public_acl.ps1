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
$rule='public-acl-python-outbound-'+[Guid]::NewGuid().ToString('N');$ruleMade=$false;$guiRule=$rule+'-gui';$guiMade=$false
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
 $gui=Join-Path $pyDir 'pythonw.exe'
 $null=New-NetFirewallRule -Name $guiRule -DisplayName $guiRule -Direction Outbound -Program $gui -Action Block -Enabled True -Profile Any
 $guiMade=$true
 $gr=Get-NetFirewallRule -Name $guiRule;$gf=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $gr
 if ("$($gr.Action)" -ne 'Block' -or "$($gr.Direction)" -ne 'Outbound' -or "$($gr.Enabled)" -ne 'True' -or $gf.Program -ine $gui) {throw 'Exact temporary GUI executable outbound restriction refused'}
 Write-Host 'PUBLIC_ACL_PARENT_AND_GUI_OUTBOUND_BLOCK_READBACK'
 & $py -I -S -B -c "import sys,ctypes,platform; assert sys.version_info[:3]==(3,14,11) and sys.flags.isolated and sys.flags.no_site; print(platform.machine())"
 if($LASTEXITCODE -ne 0){throw 'Exact local interpreter check failed'}
 & $py -I -S -B (Join-Path $PSScriptRoot 'public_acl_lease.py') (Join-Path $root 'fresh-synthetic-root')
 if($LASTEXITCODE -ne 0){throw 'Public reversible DACL/profile proof failed'}
} finally {
 $cleanupErrors=@()
 foreach($name in @($(if($guiMade){$guiRule}),$(if($ruleMade){$rule}))){
   if($name){try{Remove-NetFirewallRule -Name $name;if(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue){throw 'Temporary outbound rule remains'}}catch{$cleanupErrors+=@('Temporary rule restoration failed')}}
 }
 try{if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force};if(Test-Path -LiteralPath $root){throw 'Disposable scratch not removed'}}catch{$cleanupErrors+=@('Public scratch cleanup failed')}
 if($cleanupErrors.Count){throw ($cleanupErrors -join '; ')}
}
