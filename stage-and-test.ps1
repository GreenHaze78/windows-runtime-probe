$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ProgressPreference='SilentlyContinue'
$arch=$env:EXPECTED_ARCH
if($arch -notin 'x64','arm64'){throw 'Unknown expected architecture'}
$wanted=if($arch -eq 'x64'){'0x8664'}else{'0xaa64'}
$expected=if($arch -eq 'x64'){'X64'}else{'Arm64'}
if([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne $expected -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ne $expected -or $env:RUNNER_OS -ne 'Windows'){throw 'Only exact native Windows runner'}
$os=Get-CimInstance Win32_OperatingSystem
$disk=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
if(([int64]$os.FreePhysicalMemory*1024) -lt 8GB -or $disk.AvailableFreeSpace -lt 4GB){throw 'Resource floor not met'}
function Verify-PE([string]$p,[bool]$hardened=$false){
 $f=[IO.File]::OpenRead($p);$br=[IO.BinaryReader]::new($f)
 try{
  if($br.ReadUInt16() -ne 0x5a4d){throw 'MZ missing'}
  $f.Position=0x3c;$off=$br.ReadUInt32();if($off -gt $f.Length-96){throw 'Bad PE offset'}
  $f.Position=$off;if($br.ReadUInt32() -ne 0x4550){throw 'PE missing'}
  $machine='0x{0:x4}' -f $br.ReadUInt16();if($machine -ne $wanted){throw "Wrong native image: $machine $p"}
  $f.Position=$off+24;if($br.ReadUInt16() -ne 0x20b){throw 'PE32+ required'}
  $f.Position=$off+24+70;$flags=$br.ReadUInt16()
  if($hardened -and (($flags -band 0x4160) -ne 0x4160)){throw 'Missing ASLR/NX/CFG'}
  Write-Host "PUBLIC_PE $p architecture=$machine flags=$('{0:x4}' -f $flags) sha256=$((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant())"
 }finally{$br.Dispose();$f.Dispose()}
}
function Verify-MS([string]$p){
 $sig=Get-AuthenticodeSignature -LiteralPath $p
 if($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation'){throw "Unexpected signer: $p $($sig.Status)"}
 Write-Host "PUBLIC_MICROSOFT_PUBLISHER_OK $p $($sig.SignerCertificate.Thumbprint)"
}
function Run-Native([string]$p,[string[]]$a){& $p @a;if($LASTEXITCODE -ne 0){throw "Native exit $LASTEXITCODE from $p"}}
$reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try{
 $t=$reg.OpenSubKey('SOFTWARE\Microsoft\Speech\Recognizers\Tokens\MS-1033-80-DESK',$false)
 if(!$t){throw 'Exact desktop speech token missing'}
 try{
  $a=$t.OpenSubKey('Attributes',$false)
  try{if(!$a -or [string]$a.GetValue('Language','') -notmatch '(^|;)0*409($|;)'){throw 'Exact en-US token missing'}}finally{if($a){$a.Dispose()}}
  $clsid=[string]$t.GetValue('CLSID','')
  if($clsid -ne '{DAC9F469-0C67-4643-9258-87EC128C5941}'){throw 'Exact native engine CLSID changed'}
 }finally{$t.Dispose()}
 foreach($class in @($clsid,'{EF411752-3736-4CB4-9C8C-8EF4CCB58EFE}','{715D9C59-4442-11D2-9605-00C04F8EE628}','{41B89B6B-9399-11D2-9623-00C04F8EE628}')){
  $k=$reg.OpenSubKey("SOFTWARE\Classes\CLSID\$class\InprocServer32",$false)
  if(!$k){throw "Exact inproc COM registration absent: $class"}
  try{$p=[Environment]::ExpandEnvironmentVariables([string]$k.GetValue('','')).Trim('"')}finally{$k.Dispose()}
  if(![IO.Path]::IsPathFullyQualified($p) -or !(Test-Path -LiteralPath $p -PathType Leaf)){throw 'Unexpected inproc image path'}
  $p=[IO.Path]::GetFullPath($p)
  if(!$p.StartsWith($env:WINDIR+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected non-system COM DLL'}
  Verify-MS $p;Verify-PE $p
  if($class -eq $clsid){
   if($p -ne (Join-Path $env:WINDIR 'System32\Speech\Engines\SR\spsreng.dll')){throw 'Exact engine path changed'}
   $pin=if($arch -eq 'x64'){'e95578c47787959d5655a32a36d116e730be158829baf691cec2eb227064e551'}else{'330fe12dd94087d42d2bd98542ee3c8b80943c87d4273d94a5959b410ee9da0e'}
   if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $pin){throw 'Exact independently inventoried engine hash changed'}
  }
 }
}finally{$reg.Dispose()}
# Existing installed toolchain only; no package manager or CMake fetch.
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
Verify-MS $vswhere
$instances=@((& $vswhere -latest -products '*' -format json) -join [Environment]::NewLine | ConvertFrom-Json)
if($LASTEXITCODE -ne 0 -or $instances.Count -ne 1){throw 'Unverified installed Visual Studio'}
$vs=$instances[0].installationPath
$major=([version]$instances[0].installationVersion).Major
$generator=switch($major){17{'Visual Studio 17 2022'}18{'Visual Studio 18 2026'}default{throw 'Unknown installed generator'}}
$tools=Join-Path $vs 'VC/Tools/MSVC'
$nativeTools=@(Get-ChildItem -LiteralPath $tools -Recurse -File -Include cl.exe,link.exe,lib.exe,dumpbin.exe | Where-Object {$_.FullName -match "Host(?:arm64|x64)[\\/]$arch[\\/]"})
if(!$nativeTools -or !$nativeTools.Where({$_.Name -eq 'cl.exe'}).Count -or !$nativeTools.Where({$_.Name -eq 'link.exe'}).Count){throw 'No existing exact native target toolset'}
foreach($f in $nativeTools){Verify-MS $f.FullName}
$cmake=(Get-Command cmake.exe -CommandType Application|Select-Object -First 1).Source
$dumpbin=@($nativeTools|Where-Object {$_.Name -eq 'dumpbin.exe'}|Select-Object -First 1)
$base=Join-Path $env:RUNNER_TEMP ('public-sapi-'+[guid]::NewGuid().ToString('N'))
$build=Join-Path $base 'build'
$test=Join-Path $base 'test'
New-Item -ItemType Directory -Path $base,$build,$test|Out-Null
try {
 $target=if($arch -eq 'x64'){'x64'}else{'ARM64'}
 Run-Native $cmake @('-S',$PSScriptRoot,'-B',$build,'-G',$generator,'-A',$target,"-DCMAKE_GENERATOR_INSTANCE=$vs",'-DFETCHCONTENT_FULLY_DISCONNECTED=ON','-DFETCHCONTENT_UPDATES_DISCONNECTED=ON')
 Run-Native $cmake @('--build',$build,'--config','Release','--parallel','2')
 $exe=@(Get-ChildItem -LiteralPath $build -Recurse -Filter public-sapi-probe.exe -File)
 if($exe.Count -ne 1){throw 'Expected exact public native test executable'}
 $candidate=Join-Path $test 'public-sapi-probe.exe'
 Copy-Item -LiteralPath $exe[0].FullName -Destination $candidate
 Verify-PE $candidate $true
 $child=@(Get-ChildItem -LiteralPath $build -Recurse -Filter public-sapi-child.exe -File)
 if($child.Count -ne 1){throw 'Expected exact public GUI-subsystem child executable'}
 $childDest=Join-Path $test 'public-sapi-child.exe'
 Copy-Item -LiteralPath $child[0].FullName -Destination $childDest
 Verify-PE $childDest $true
 if(!$dumpbin){throw 'No existing native PE inspection'}
 Run-Native $dumpbin[0].FullName @('/DEPENDENTS',$candidate)
 Run-Native $dumpbin[0].FullName @('/LOADCONFIG',$candidate)
 Run-Native $dumpbin[0].FullName @('/HEADERS',$childDest)
 Run-Native $dumpbin[0].FullName @('/LOADCONFIG',$childDest)
 $fixtures=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures.json') -Raw|ConvertFrom-Json
 if(@($fixtures).Count -ne 3){throw 'Unexpected generic input extent'}
 for($i=1;$i -le 3;$i++){
  $f=$fixtures[$i-1]
  if($f.file -ne "fixture-$i.b64"){throw 'Unexpected fixture path'}
  $raw=[Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $PSScriptRoot $f.file) -Raw).Trim())
  if($raw.Length -ne $f.bytes -or $raw.Length -lt 6444 -or $raw.Length -gt 256044){throw 'Invalid generic input bytes'}
  $p=Join-Path $test "fixture-$i.wav"
  [IO.File]::WriteAllBytes($p,$raw)
  if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $f.sha256){throw 'Generic fixture SHA mismatch'}
 }
 [IO.File]::WriteAllText((Join-Path $test 'not-granted.txt'),'public synthetic test only')
 & $candidate
 if($LASTEXITCODE -ne 0){throw "Public contained SAPI returned $LASTEXITCODE"}
}finally{
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
