param([Parameter(Mandatory=$true)][string]$Python,[Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Arch)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest;$ProgressPreference='SilentlyContinue'
if($Arch -notin 'x64','arm64'){throw 'Exact architecture required'}
$hostTriple=if($Arch -eq 'x64'){'x86_64-pc-windows-msvc'}else{'aarch64-pc-windows-msvc'}
$env:RUSTUP_AUTO_INSTALL='0'
$rustup=(Get-Command rustup.exe -CommandType Application|Select-Object -First 1).Source
$installed=@(& $rustup toolchain list);if($LASTEXITCODE -ne 0){throw 'Existing Rust toolchain inventory failed'}
 $nativeTools=@($installed | Where-Object {$_ -match "^stable-$hostTriple(?:\s|$)"})
if($nativeTools.Count -ne 1){throw 'Existing exact native Rust stable toolchain unavailable; no installation attempted'}
$toolchain="stable-$hostTriple"
$cargo=(& $rustup which --toolchain $toolchain cargo).Trim();if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $cargo -PathType Leaf)){throw 'Existing cargo not available'}
$rustc=(& $rustup which --toolchain $toolchain rustc).Trim();if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $rustc -PathType Leaf)){throw 'Existing rustc not available'}
$rustInfo=@(& $rustc -vV)
$rustExit=$LASTEXITCODE
$info=($rustInfo -join "`n").Replace("`r","")
Write-Host "PUBLIC_EXISTING_RUST_INVENTORY $info"
$hostLine=[regex]::Match($info,'(?m)^host: ([^\r\n]+)$')
$releaseLine=[regex]::Match($info,'(?m)^release: (\d+\.\d+\.\d+)')
if($rustExit -ne 0 -or !$hostLine.Success -or $hostLine.Groups[1].Value -ne $hostTriple -or !$releaseLine.Success){throw 'Exact native Rust compiler identity missing'}
$version=[version]$releaseLine.Groups[1].Value;if($version -lt [version]'1.88.0'){throw 'Existing compiler too old'}
Write-Host "PUBLIC_EXISTING_RUST_NATIVE $info"
Write-Host "PUBLIC_EXISTING_RUSTC_SHA256 $((Get-FileHash -LiteralPath $rustc -Algorithm SHA256).Hash.ToLowerInvariant())"
Write-Host "PUBLIC_EXISTING_CARGO_SHA256 $((Get-FileHash -LiteralPath $cargo -Algorithm SHA256).Hash.ToLowerInvariant())"
& $cargo --version --verbose;if($LASTEXITCODE -ne 0){throw 'Existing cargo identity failed'}
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
function Verify-MS([string]$p){
 $sig=Get-AuthenticodeSignature -LiteralPath $p
 if($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation'){throw 'Existing MSVC tool publisher refused'}
 Write-Host "PUBLIC_EXISTING_MSVC $p $($sig.SignerCertificate.Thumbprint) $((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant())"
}
Verify-MS $vswhere
$vs=(& $vswhere -latest -products '*' -property installationPath|Select-Object -First 1);if($LASTEXITCODE -ne 0 -or !$vs){throw 'No existing Visual Studio'}
$vc=Get-ChildItem -LiteralPath (Join-Path $vs 'VC/Tools/MSVC') -Directory | Sort-Object {[version]$_.Name} -Descending | Select-Object -First 1
$targetTools=Join-Path $vc.FullName "bin/Host$Arch/$Arch"
foreach($n in 'link.exe','lib.exe','dumpbin.exe','cl.exe'){Verify-MS (Join-Path $targetTools $n)}
# Explicit existing native linker and SDK paths. No shell quoting,
# VS developer-script invocation, automatic tool selection or install.
$sdkRoot=Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
$sdks=@(Get-ChildItem -LiteralPath (Join-Path $sdkRoot 'Lib') -Directory | Where-Object {$_.Name -match '^10\.0\.\d+\.\d+$' -and (Test-Path -LiteralPath (Join-Path $_.FullName "um/$Arch/kernel32.lib")) -and (Test-Path -LiteralPath (Join-Path $_.FullName "ucrt/$Arch/ucrt.lib"))} | Sort-Object {[version]$_.Name} -Descending)
if(!$sdks.Count){throw 'Exact existing Windows SDK native libraries absent'}
$sdk=$sdks[0]
$vcLib=Join-Path $vc.FullName "lib/$Arch"
$um=Join-Path $sdk.FullName "um/$Arch";$ucrt=Join-Path $sdk.FullName "ucrt/$Arch"
foreach($f in @((Join-Path $vcLib 'libcmt.lib'),(Join-Path $vcLib 'msvcrt.lib'),(Join-Path $um 'kernel32.lib'),(Join-Path $um 'advapi32.lib'),(Join-Path $ucrt 'ucrt.lib'))){
 if(!(Test-Path -LiteralPath $f -PathType Leaf)){throw "Exact native SDK library missing: $f"}
 Write-Host "PUBLIC_EXISTING_SDK_LIB $f $((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant())"
}
$env:LIB="$vcLib;$um;$ucrt"
$includeRoot=Join-Path $sdkRoot ("Include/"+$sdk.Name)
$env:INCLUDE=(@((Join-Path $vc.FullName 'include'),(Join-Path $includeRoot 'ucrt'),(Join-Path $includeRoot 'um'),(Join-Path $includeRoot 'shared')) -join ';')
$env:PATH="$targetTools;"+(Split-Path -Parent $rustc)+";"+$env:SystemRoot+"\System32"
$targetEnv="CARGO_TARGET_"+$hostTriple.ToUpperInvariant().Replace('-','_')+"_LINKER"
[Environment]::SetEnvironmentVariable($targetEnv,(Join-Path $targetTools 'link.exe'),'Process')
Write-Host "PUBLIC_EXISTING_SDK_VERSION $($sdk.Name)"
$env:RUSTC=$rustc;$env:RUSTUP_TOOLCHAIN=$toolchain;$env:PYO3_PYTHON=$Python
$env:PYO3_BUILD_EXTENSION_MODULE='1';$env:PYO3_USE_RAW_DYLIB='1'
$env:CARGO_NET_OFFLINE='true';$env:CARGO_INCREMENTAL='0'
$env:CARGO_BUILD_JOBS='2'
$env:CARGO_HOME=Join-Path $Root 'cargo-home';New-Item -ItemType Directory -Path $env:CARGO_HOME|Out-Null
$vendorRoot=Join-Path $Root 'rust-source-stage';$archives=Join-Path $Root 'rust-source-archives'
New-Item -ItemType Directory -Path $archives|Out-Null
$planPath=Join-Path $PSScriptRoot 'exact-public-source-plan.json'
if((Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'ec263cd3b2258f0721a9b7d0dffc922508825d79d90119a48bde643cab0568c1'){throw 'Exact source scope changed'}
$plan=Get-Content -LiteralPath $planPath -Raw|ConvertFrom-Json
if(@($plan.crates).Count -ne 101){throw 'Exact crate scope differs'}
function Fetch-Exact([string]$url,[string]$path,[string]$sha){
 $u=[uri]$url
 if($u.Scheme -ne 'https' -or $u.Host -notin 'pypi.org','static.crates.io'){throw 'Unexpected source publisher'}
 & ((Get-Command curl.exe -CommandType Application|Select-Object -First 1).Source) --fail --location --silent --show-error --retry 1 --connect-timeout 30 --max-time 120 --max-filesize 134217728 --proto '=https' --proto-redir '=https' --output $path $url
 if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $path -PathType Leaf)){throw 'Exact source archive download failed'}
 $file=Get-Item -LiteralPath $path
 if($file.Length -lt 1 -or $file.Length -gt 128MB -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'Exact source archive hash mismatch'}
 return $file.Length
}
$bytes=[int64](Fetch-Exact $plan.source.url (Join-Path $archives $plan.source.name) $plan.source.sha256)
# Registry index independently corroborates each exact checksum and yanked
# status; the Git release lock and source sdist are separately pinned.
foreach($crate in $plan.crates){
 $name=[string]$crate.name;$v=[string]$crate.version
 if($name -notmatch '^[a-z0-9_-]+$' -or $v -notmatch '^[0-9A-Za-z.+-]+$'){throw 'Unexpected registry path'}
 $index=if($name.Length -eq 1){"1/$name"}elseif($name.Length -eq 2){"2/$name"}elseif($name.Length -eq 3){"3/$($name.Substring(0,1))/$name"}else{"$($name.Substring(0,2))/$($name.Substring(2,2))/$name"}
 $metadata=Invoke-WebRequest -Uri "https://index.crates.io/$index" -TimeoutSec 30
 $rows=@($metadata.Content -split "`n"|Where-Object {$_}|ForEach-Object {$_|ConvertFrom-Json}|Where-Object {$_.vers -eq $v})
 if($rows.Count -ne 1 -or $rows[0].cksum -ne $crate.sha256 -or $rows[0].yanked -eq $true){throw "Registry source lock or yanked status refused: $name $v"}
 $bytes+=[int64](Fetch-Exact $crate.url (Join-Path $archives "$name-$v.crate") $crate.sha256)
 if($bytes -gt 256MB){throw 'Public source archives exceed total ceiling'}
 Write-Host "PUBLIC_LOCKED_CRATE $name $v $($crate.sha256)"
}
Write-Host "PUBLIC_ALL_EXACT_SOURCE_ARCHIVES bytes=$bytes"
& $Python -I -S -B (Join-Path $PSScriptRoot 'stage_crates.py') $archives $vendorRoot
if($LASTEXITCODE -ne 0){throw 'Exact source staging failed'}
$src=Join-Path $vendorRoot 'source';$vendor=Join-Path $vendorRoot 'vendor'
$cfg=Join-Path $env:CARGO_HOME 'config.toml'
$escaped=$vendor.Replace('\','/')
@"
[source.crates-io]
replace-with = "exact-vendored-sources"
[source.exact-vendored-sources]
directory = "$escaped"
[net]
offline = true
"@|Set-Content -LiteralPath $cfg -Encoding utf8NoBOM
# Prove target dependency selection excludes the quarantined WASM-only
# package before executing any source build script. No Cargo resolver network.
Push-Location -LiteralPath $src
try{
 $targetTree=@(& $cargo tree --locked --offline --target $hostTriple --edges normal,build --prefix none 2>&1)
 if($LASTEXITCODE -ne 0){throw 'Exact offline native dependency tree refused'}
 $targetText=$targetTree -join "`n"
 if($targetText -match '(?im)^(wit-bindgen-rt|wasi|wasip2|wasm-bindgen)(\s|$)'){
  throw 'Unexpected WASM/WASI dependency in native target tree'
 }
 Write-Host "PUBLIC_NATIVE_TREE_EXCLUDES_WASM $hostTriple"
 $targetTree|ForEach-Object{Write-Host "PUBLIC_NATIVE_DEPENDENCY $_"}
}finally{Pop-Location}
# Existing Rust source tree, no pip or maturin installer. Cargo uses only
# verified vendored ordinary files. Build scripts are executed on the public
# disposable runner; Cargo offline is not whole-runner network isolation.
$rootRemap=$Root.Replace('\','/')
$env:RUSTFLAGS="-C force-frame-pointers=yes -C control-flow-guard=yes -C link-arg=/guard:cf -C link-arg=/DYNAMICBASE -C link-arg=/NXCOMPAT -C link-arg=/Brepro --remap-path-prefix=$rootRemap=C:/public-source-build"
$env:CARGO_PROFILE_RELEASE_STRIP='symbols';$env:CARGO_PROFILE_RELEASE_LTO='fat'
# Previously observed two independent byte-identical builds on the same
# exact updated lock and source plan. A new matching actual compilation
# reuses that reproducibility evidence rather than repeating it needlessly.
$priorPairs=@{
 x64=@{sha256='8d8ca2f1b575a226ec7c6e218742ca6db665b9ceda69329efbe5d563f951c3e1';bytes=6092800;run=51851513018;job=160305237410;commit='7b1ae08e542af7ee89e0f3790af1c3cb86551785'}
 arm64=@{sha256='cb88ffb37e9bda5ce5a659b648a3615b6a92e4405e46f76ca7b563cea604aa7a';bytes=5210112;run=51851513018;job=160306754537;commit='7b1ae08e542af7ee89e0f3790af1c3cb86551785'}
}
$priorMatch=$null
$outputs=@()
for($pass=1;$pass -le 2;$pass++){
 $free=[int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory*1024
 $disk=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Root))
 if($free -lt 6GB -or $disk.AvailableFreeSpace -lt 5GB){throw 'Source build resource floor not met'}
 $env:CARGO_TARGET_DIR=Join-Path $Root "rust-target"
 if(Test-Path -LiteralPath $env:CARGO_TARGET_DIR){throw "Fresh independent build target required"}
 $log=Join-Path $Root "rust-build-$pass.log"
 Push-Location -LiteralPath $src
 try{
  & $cargo build --release --lib --target $hostTriple --locked --offline --jobs 2 2>&1 | Tee-Object -FilePath $log
  if($LASTEXITCODE -ne 0){throw "Exact offline Cargo build $pass failed"}
 }finally{Pop-Location}
 $dll=Join-Path $env:CARGO_TARGET_DIR "$hostTriple/release/_pydantic_core.dll"
 if(!(Test-Path -LiteralPath $dll -PathType Leaf)){throw 'Expected exact built core library missing'}
 $hash=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
 $saved=Join-Path $Root "rebuilt-pass-$pass.dll"
 Copy-Item -LiteralPath $dll -Destination $saved
 $outputs+=@{pass=$pass;sha256=$hash;bytes=(Get-Item -LiteralPath $saved).Length;path=$saved}
 Remove-Item -LiteralPath $env:CARGO_TARGET_DIR -Recurse -Force
 if(Test-Path -LiteralPath $env:CARGO_TARGET_DIR){throw 'Disposable build tree cleanup failed'}
 Write-Host "PUBLIC_REPRODUCIBLE_CORE_PASS $pass $hash $($outputs[-1].bytes)"
 if($pass -eq 1 -and $priorPairs.ContainsKey($Arch)){
  $prior=$priorPairs[$Arch]
  if($hash -eq $prior.sha256 -and $outputs[0].bytes -eq $prior.bytes){
   $priorMatch=$prior
   Write-Host "PUBLIC_MATCHED_PRIOR_TWO_EXACT_BUILDS $($prior.run) $($prior.job) $hash"
   break
  }
 }
}
if($priorMatch){
 if($outputs.Count -ne 1 -or $outputs[0].sha256 -ne $priorMatch.sha256 -or $outputs[0].bytes -ne $priorMatch.bytes){throw 'Prior reproducibility witness mismatch'}
}else{
 if($outputs.Count -ne 2 -or $outputs[0].sha256 -ne $outputs[1].sha256 -or $outputs[0].bytes -ne $outputs[1].bytes){throw 'Two fresh independent exact source builds were not byte-identical; refuse replacement'}
}
$built=Join-Path $Root 'rebuilt-core.pyd'
Copy-Item -LiteralPath $outputs[0].path -Destination $built
& (Join-Path $targetTools 'dumpbin.exe') /HEADERS $built
if($LASTEXITCODE -ne 0){throw 'Native header inspection failed'}
& (Join-Path $targetTools 'dumpbin.exe') /LOADCONFIG $built
if($LASTEXITCODE -ne 0){throw 'Native load config inspection failed'}
& (Join-Path $targetTools 'dumpbin.exe') /DEPENDENTS $built
if($LASTEXITCODE -ne 0){throw 'Native import inspection failed'}
$evidence=@{source_sha256=$plan.source.sha256;cargo_lock_sha256=$plan.cargo_lock_sha256;upstream_cargo_lock_sha256=$plan.upstream_cargo_lock_sha256;core_sha256=$outputs[0].sha256;bytes=$outputs[0].bytes;native_arch=$Arch;two_builds_exact=$true;builds_this_run=$outputs.Count;matched_prior_two_builds=$priorMatch;offline_cargo=$true;compiler=$info;source_vendor_manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $vendorRoot 'source-vendor-evidence.json') -Algorithm SHA256).Hash.ToLowerInvariant()}
$evidence|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $Root 'rebuilt-core-evidence.json') -Encoding utf8NoBOM
Write-Host "PUBLIC_REBUILT_CORE_QUALIFIED_BUILD $($outputs[0].sha256)"
# Exact rebuilt native PE hardening bits: dynamic base (0x40), NX (0x100), CFG (0x4000).
$f=[IO.File]::OpenRead($built);$r=[IO.BinaryReader]::new($f)
try{
 if($r.ReadUInt16() -ne 0x5a4d){throw 'Not PE'}
 $f.Position=0x3c;$o=$r.ReadUInt32();if($o -gt $f.Length-96){throw 'Invalid PE header'}
 $f.Position=$o;if($r.ReadUInt32() -ne 0x4550){throw 'Invalid PE signature'}
 $m=$r.ReadUInt16();$expected=if($Arch -eq 'x64'){0x8664}else{0xaa64}
 if($m -ne $expected){throw 'Wrong rebuilt core PE architecture'}
 $f.Position=$o+24;if($r.ReadUInt16() -ne 0x20b){throw 'Expected PE32+'}
 $f.Position=$o+24+70;if(($r.ReadUInt16() -band 0x4140) -ne 0x4140){throw 'Rebuilt native core missing ASLR/NX/CFG'}
}finally{$r.Dispose();$f.Dispose()}

