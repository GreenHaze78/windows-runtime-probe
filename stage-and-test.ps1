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
if(([int64]$os.FreePhysicalMemory*1024) -lt 8GB -or $disk.AvailableFreeSpace -lt 6GB){throw 'Resource floor not met'}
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
$base=Join-Path $env:RUNNER_TEMP ('public-asr-'+[guid]::NewGuid().ToString('N'))
$build=Join-Path $base 'build'
$test=Join-Path $base 'test'
New-Item -ItemType Directory -Path $base,$build,$test|Out-Null
try {

 $source=Join-Path $base 'source'
 $ref='96ec4d9823e9d0211944172da35f9f29134af990'
 $git=(Get-Command git.exe -CommandType Application|Select-Object -First 1).Source
 $meta=Invoke-RestMethod -Uri "https://api.github.com/repos/ggml-org/whisper.cpp/commits/$ref" -Headers @{'User-Agent'='generic-public-asr-qualification';'Accept'='application/vnd.github+json'} -TimeoutSec 30
 if($meta.sha -ne $ref -or $meta.commit.verification.verified -ne $true -or $meta.commit.verification.reason -ne 'valid' -or $meta.commit.tree.sha -ne 'bf31a3c3535eea85fef3bb7e5b4fee55132dc1c3'){throw 'Exact verified upstream commit absent'}
 Write-Host "PUBLIC_SOURCE_VERIFIED $ref tree=$($meta.commit.tree.sha)"
 Run-Native $git @('-c','core.autocrlf=false','init',$source)
 Run-Native $git @('-C',$source,'-c','core.autocrlf=false','-c','protocol.file.allow=never','-c','protocol.ext.allow=never','fetch','--no-tags','--depth=1','https://github.com/ggml-org/whisper.cpp.git',$ref)
 Run-Native $git @('-C',$source,'fsck','--full','--strict')
 $tree=(& $git -C $source rev-parse 'FETCH_HEAD^{tree}').Trim()
 if($LASTEXITCODE -ne 0 -or $tree -ne $meta.commit.tree.sha){throw 'Verified upstream tree differs'}
 $rows=@(& $git -C $source ls-tree -r --full-tree FETCH_HEAD)
 if($LASTEXITCODE -ne 0 -or !$rows.Count -or $rows.Count -gt 10000){throw 'Unexpected exact source tree extent'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($row in $rows){
  if($row -notmatch '^(100644|100755) blob ([0-9a-f]{40})\s+([A-Za-z0-9_.+/@ -]+)$'){throw "Unsupported link, submodule or source tree path: $row"}
  $rel=$Matches[3]
  if($rel.StartsWith('/') -or !$seen.Add($rel)){throw 'Unsafe or duplicate source path'}
  foreach($component in $rel.Split('/')){
   if(!$component -or $component -in '.','..','.git' -or $component.EndsWith('.') -or $component.EndsWith(' ') -or $component -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)'){throw 'Unsafe Windows source component'}
  }
 }
 Run-Native $git @('-C',$source,'-c','core.autocrlf=false','checkout','--detach','FETCH_HEAD')
 $head=(& $git -C $source rev-parse HEAD).Trim();if($LASTEXITCODE -ne 0 -or $head -ne $ref){throw 'Exact upstream checkout changed'}
 $bytes=[int64]0
 foreach($row in $rows){
  $null=$row -match '^(100644|100755) blob ([0-9a-f]{40})\s+([A-Za-z0-9_.+/@ -]+)$'
  $hash=$Matches[2];$p=Join-Path $source $Matches[3]
  $f=Get-Item -LiteralPath $p
  if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -gt 128MB){throw 'Unsafe upstream member extent'}
  $bytes+=$f.Length;if($bytes -gt 512MB){throw 'Upstream source exceeds bound'}
  $data=[IO.File]::ReadAllBytes($p)
  $prefix=[Text.Encoding]::ASCII.GetBytes("blob $($data.Length)"+[char]0)
  $h=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA1)
  try{$h.AppendData($prefix);$h.AppendData($data);$actual=[Convert]::ToHexString($h.GetHashAndReset()).ToLowerInvariant()}finally{$h.Dispose()}
  if($actual -ne $hash){throw "Exact upstream blob mismatch: $p"}
 }
 Write-Host "PUBLIC_SOURCE_BLOBS_OK $($rows.Count) bytes=$bytes"
 $license=Get-Content -LiteralPath (Join-Path $source 'LICENSE') -Raw
 if($license -notmatch 'MIT License' -or $license -notmatch 'Permission is hereby granted'){throw 'Unexpected source licensing'}
 $model=Join-Path $test 'ggml-base.en.bin'
 $modelRef='80da2d8bfee42b0e836fc3a9890373e5defc00a6'
 $uri="https://huggingface.co/ggerganov/whisper.cpp/resolve/$modelRef/ggml-base.en.bin"
 Invoke-WebRequest -Uri $uri -OutFile $model -TimeoutSec 180
 if((Get-Item -LiteralPath $model).Length -ne 147964211 -or (Get-FileHash -LiteralPath $model -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'a03779c86df3323075f5e796cb2ce5029f00ec8869eee3fdfb897afe36c6d002' -or (Get-FileHash -LiteralPath $model -Algorithm SHA1).Hash.ToLowerInvariant() -ne '137c40403d78fd54d454da0f9bd998f78703390c'){throw 'Exact upstream model identity differs'}
 Write-Host 'PUBLIC_EXACT_MODEL_SHA256_AND_UPSTREAM_SHA1_OK'

 $target=if($arch -eq 'x64'){'x64'}else{'ARM64'}
 Run-Native $cmake @('-S',$PSScriptRoot,'-B',$build,'-G',$generator,'-A',$target,"-DCMAKE_GENERATOR_INSTANCE=$vs","-DPUBLIC_REVIEWED_SOURCE=$source",'-DFETCHCONTENT_FULLY_DISCONNECTED=ON','-DFETCHCONTENT_UPDATES_DISCONNECTED=ON')
 Run-Native $cmake @('--build',$build,'--config','Release','--parallel','2','--target','public-asr-probe','public-asr-child','public-asr-core')
 $exe=@(Get-ChildItem -LiteralPath $build -Recurse -Filter public-asr-probe.exe -File)
 if($exe.Count -ne 1){throw 'Expected exact public native test executable'}
 $candidate=Join-Path $test 'public-asr-probe.exe'
 Copy-Item -LiteralPath $exe[0].FullName -Destination $candidate
 Verify-PE $candidate $true
 $child=@(Get-ChildItem -LiteralPath $build -Recurse -Filter public-asr-child.exe -File)
 if($child.Count -ne 1){throw 'Expected exact public GUI-subsystem child executable'}
 $childDest=Join-Path $test 'public-asr-child.exe'
 Copy-Item -LiteralPath $child[0].FullName -Destination $childDest
 Verify-PE $childDest $true
 $dll=@(Get-ChildItem -LiteralPath $build -Recurse -Filter public-asr-core.dll -File)
 if($dll.Count -ne 1){throw 'Expected exact native ASR ABI library'}
 $dllDest=Join-Path $test 'public-asr-core.dll'
 Copy-Item -LiteralPath $dll[0].FullName -Destination $dllDest
 Verify-PE $dllDest $true
 if(!$dumpbin){throw 'No existing native PE inspection'}
 Run-Native $dumpbin[0].FullName @('/DEPENDENTS',$candidate)
 Run-Native $dumpbin[0].FullName @('/LOADCONFIG',$candidate)
 Run-Native $dumpbin[0].FullName @('/HEADERS',$childDest)
 Run-Native $dumpbin[0].FullName @('/LOADCONFIG',$childDest)
 Run-Native $dumpbin[0].FullName @('/DEPENDENTS',$dllDest)
 Run-Native $dumpbin[0].FullName @('/EXPORTS',$dllDest)
 Run-Native $dumpbin[0].FullName @('/LOADCONFIG',$dllDest)
 $fixtures=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures.json') -Raw|ConvertFrom-Json
 if(@($fixtures).Count -ne 11){throw 'Unexpected generic input extent'}
 for($i=1;$i -le 11;$i++){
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
 if($LASTEXITCODE -ne 0){throw "Public contained offline ASR returned $LASTEXITCODE"}

 # Separate owner approval is required before the transfer branch can run.
 # Only these fresh public files, not the model or generic PCM/development
 # directory, are copied. Eligibility remains a standard public runner.
 $transfer=Join-Path $env:RUNNER_TEMP "public-asr-transfer-$arch"
 if(Test-Path -LiteralPath $transfer){throw 'Unexpected existing transfer directory'}
 New-Item -ItemType Directory -Path $transfer|Out-Null
 Copy-Item -LiteralPath $dllDest -Destination (Join-Path $transfer 'public-asr-core.dll')
 Copy-Item -LiteralPath (Join-Path $source 'LICENSE') -Destination (Join-Path $transfer 'LICENSE.whisper')
 $ggmlLicense=Join-Path $source 'ggml/LICENSE'
 if(Test-Path -LiteralPath $ggmlLicense -PathType Leaf){Copy-Item -LiteralPath $ggmlLicense -Destination (Join-Path $transfer 'LICENSE.ggml')}
 foreach($n in 'CMakeLists.txt','recognizer_abi.cpp','recognizer_abi.h','probe.cpp','stage-and-test.ps1'){
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Destination (Join-Path $transfer $n)
 }
 $files=@();$total=[int64]0
 foreach($f in Get-ChildItem -LiteralPath $transfer -File){
  $total+=$f.Length
  $files+=@{name=$f.Name;bytes=$f.Length;sha256=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
 }
 if($files.Count -lt 7 -or $files.Count -gt 8 -or $total -gt 16MB){throw 'Public native ASR transfer bounded scope exceeded'}
 $manifest=[ordered]@{
  format=1;architecture=$arch;workflowCommit=$env:GITHUB_SHA;upstreamCommit=$ref;upstreamTree=$tree;
  modelCommit=$modelRef;modelSha256='a03779c86df3323075f5e796cb2ce5029f00ec8869eee3fdfb897afe36c6d002';
  modelBytes=147964211;abi=1;audioContext=512;threads=4;qualifyingChildExit=0;files=$files
 }
 [IO.File]::WriteAllText((Join-Path $transfer 'PUBLIC_BUILD_MANIFEST.json'),($manifest|ConvertTo-Json -Depth 9 -Compress),[Text.UTF8Encoding]::new($false))
 if($total+(Get-Item -LiteralPath (Join-Path $transfer 'PUBLIC_BUILD_MANIFEST.json')).Length -gt 16MB){throw 'Public transfer final total exceeds bound'}
 Write-Host "PUBLIC_TRANSFER bytes=$total files=$($files.Count) manifest=$((Get-FileHash -LiteralPath (Join-Path $transfer 'PUBLIC_BUILD_MANIFEST.json') -Algorithm SHA256).Hash.ToLowerInvariant())"

}finally{
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
