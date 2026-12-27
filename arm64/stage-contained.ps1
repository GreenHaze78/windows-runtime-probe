$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'
$arch = $env:PROBE_ARCH
if ($arch -ne 'arm64') { throw 'This distinct buffer API qualification is ARM64 only' }
if ($arch -notin 'x64','arm64') { throw "Unknown architecture" }
if (($env:RUNNER_ARCH -ne $arch.ToUpperInvariant()) -or ($env:RUNNER_OS -ne 'Windows')) { throw "Runner architecture mismatch" }
$sys = Get-CimInstance Win32_OperatingSystem
$machine = Get-CimInstance Win32_ComputerSystem
$available = [int64]$sys.FreePhysicalMemory * 1024
$disk = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
Write-Host "OS=$($sys.Caption); version=$($sys.Version); runner=$env:RUNNER_ARCH; availableRAM=$available; totalRAM=$($machine.TotalPhysicalMemory); logicalCPU=$($machine.NumberOfLogicalProcessors); freeDisk=$($disk.AvailableFreeSpace)"
if ($available -lt 8GB -or $disk.AvailableFreeSpace -lt 15GB) { throw "Resource floor not met before download" }
$stage = Join-Path $env:RUNNER_TEMP ("public-runtime-" + [guid]::NewGuid().ToString('N'))
$bin = Join-Path $stage 'runtime'
$model = Join-Path $stage 'model'
$py = Join-Path $stage 'python'
$null = New-Item -ItemType Directory -Path $stage,$bin,$model,$py
$rule = $null
$scopedEgressVerified = $false
function Verify-Hash([string]$Path,[string]$Expected) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) { throw "Hash mismatch: $([IO.Path]::GetFileName($Path))" }
    Write-Host "SHA256 $([IO.Path]::GetFileName($Path)) $actual"
}
function Fetch([string]$Url,[string]$Path) {
    & curl.exe --fail --location --silent --show-error --retry 1 --connect-timeout 30 --max-time 900 --proto '=https' --proto-redir '=https' --output $Path $Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $([IO.Path]::GetFileName($Path))" }
}
function Verify-Publisher([string]$Path,[string]$SubjectPattern) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch $SubjectPattern) { throw "Publisher signature did not qualify: $([IO.Path]::GetFileName($Path)): $($sig.Status)" }
    Write-Host "Verified publisher: $([IO.Path]::GetFileName($Path)) $($sig.SignerCertificate.Subject) $($sig.SignerCertificate.Thumbprint)"
}
function Verify-PE([string]$Path) {
    $f=[IO.File]::OpenRead($Path); $r=[IO.BinaryReader]::new($f)
    try {
        if($r.ReadUInt16() -ne 0x5a4d) {throw 'Not MZ'}
        $f.Position=0x3c; $off=$r.ReadUInt32()
        if($off -gt $f.Length-24){throw 'Bad PE offset'}
        $f.Position=$off
        if($r.ReadUInt32() -ne 0x4550){throw 'Not PE'}
        $actual=$r.ReadUInt16()
        $expected=if($arch -eq 'x64'){0x8664}else{0xaa64}
        if($actual -ne $expected){throw ("Wrong PE architecture: {0} (actual 0x{1:x4}, expected 0x{2:x4})" -f [IO.Path]::GetFileName($Path),$actual,$expected)}
    } finally {$r.Dispose();$f.Dispose()}
}
function Unzip-Checked([string]$Archive,[string]$Destination,[string]$Prefix,[int64]$Limit) {
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $sum = [int64]0
    try {
        foreach($entry in $zip.Entries) {
            $name = $entry.FullName
            if (!$name -or $name.StartsWith('/') -or $name.Contains([char]92) -or $name.Contains(':') -or $name.Contains([char]0) -or @($name.Split('/') | Where-Object {$_ -in '.', '..'}).Count) {throw 'Unsafe archive path'}
            $unixType=($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($unixType -notin 0,0x8000,0x4000) {throw 'Unexpected archive entry type'}
            if (-not $seen.Add($name)) {throw 'Duplicate archive path'}
            $sum += $entry.Length
            if ($sum -gt $Limit) {throw 'Archive size limit exceeded'}
        }
        foreach($entry in $zip.Entries) {
            if (!$entry.FullName.StartsWith($Prefix,[StringComparison]::Ordinal) -or !$entry.Name){continue}
            $relative=$entry.FullName.Substring($Prefix.Length)
            if (!$relative -or ( $Prefix -and $relative.Contains('/'))) {throw 'Unexpected native asset path'}
            $target=Join-Path $Destination $relative
            $canonical=[IO.Path]::GetFullPath($target)
            $prefixPath=[IO.Path]::GetFullPath($Destination).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
            if(!$canonical.StartsWith($prefixPath,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe destination'}
            $parent=[IO.Path]::GetDirectoryName($canonical)
            $null=New-Item -Path $parent -ItemType Directory -Force
            if(Test-Path -LiteralPath $canonical){throw "Archive file collision"}
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$canonical,$false)
        }
    } finally {$zip.Dispose()}
}
try {
    # Verify exact official embeddable CPython, separately from inference runtime.
    $tag = if ($arch -eq 'x64') {'amd64'} else {'arm64'}
    $pythonHash = if ($arch -eq 'x64') {'52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964'} else {'e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e'}
    $pythonZip=Join-Path $stage 'python.zip'
    Fetch "https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-$tag.zip" $pythonZip
    Verify-Hash $pythonZip $pythonHash
    Unzip-Checked $pythonZip $py '' 128MB
    # The pinned ARM64 CPython 3.14.11 archive includes one specific signed
    # x64-header ARM64X support DLL. Diagnostic run 51684431073 independently
    # identified its hybrid metadata and found no Python image dependent on it.
    # Keep the original archive unchanged, but quarantine this exact member
    # outside the Python/runtime load directories. No mixed-architecture
    # exception is granted to Verify-PE or to the dependency inventory.
    if ($arch -eq 'arm64') {
        $hybrid = Join-Path $py 'vcruntime140_1.dll'
        Verify-Hash $hybrid '60c70e34e2e156f8bd214b92c2125c252e17d86ac8a25799ea1a4ecabde1d97c'
        Verify-Publisher $hybrid 'Microsoft Corporation'
        $quarantined = Join-Path $stage 'vcruntime140_1.dll.quarantined'
        Move-Item -LiteralPath $hybrid -Destination $quarantined
        if ((Test-Path -LiteralPath $hybrid) -or !(Test-Path -LiteralPath $quarantined -PathType Leaf)) {throw 'Hybrid DLL quarantine failed'}
        Write-Host 'Pinned ARM64X companion quarantined (not admitted to runtime)'
    }
    foreach($f in Get-ChildItem -LiteralPath $py -File | Where-Object {$_.Extension -in '.exe','.dll','.pyd'}) { Verify-PE $f.FullName }
    $exe=Join-Path $py 'python.exe'
    Verify-Publisher $exe 'Python Software Foundation'
    Verify-Publisher (Join-Path $py 'python314.dll') 'Python Software Foundation'

    # Download native runtime packages only. No restore/build/pip package install.
    $packages = @{'microsoft.ml.onnxruntime'='1.32.0'; 'microsoft.ml.onnxruntimegenai'='0.20.0'}
    foreach($id in $packages.Keys) {
        $v=$packages[$id]
        $pkg=Join-Path $stage "$id.$v.nupkg"
        Fetch "https://api.nuget.org/v3-flatcontainer/$id/$v/$id.$v.nupkg" $pkg
        $expected = if ($id -eq 'microsoft.ml.onnxruntime') {'a9150bc2992cbbb6722070da9910e1ffa989a8bfc67bdd5bb8e745ca755641db'} else {'4f6bec1befdbe93c177b6c10592c0d5c531657addb4854f28ba14cf0057d38c8'}
        Verify-Hash $pkg $expected
        & dotnet nuget verify $pkg --all
        if($LASTEXITCODE -ne 0){throw 'NuGet signature verification failed'}
        Write-Host "Package hash: $((Get-FileHash -LiteralPath $pkg -Algorithm SHA256).Hash)"
        Unzip-Checked $pkg $bin "runtimes/win-$arch/native/" 2GB
    }
    foreach($required in 'onnxruntime.dll','onnxruntime-genai.dll'){
        if(!(Test-Path -LiteralPath (Join-Path $bin $required) -PathType Leaf)){throw "Missing $required"}
    }
    foreach($f in Get-ChildItem -LiteralPath $bin -File | Where-Object {$_.Extension -in '.dll','.exe'}){
        Verify-PE $f.FullName
        Verify-Publisher $f.FullName 'Microsoft Corporation'
        Write-Host "Native SHA256 $($f.Name) $((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash)"
    }
    # Plan application-local licensed release redist DLLs before inference.
    # Never copy arbitrary System32 DLLs or overwrite Python/publisher copies.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'inspect_pe.py') -Destination (Join-Path $py 'inspect_pe.py')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vc_stage.py') -Destination (Join-Path $py 'vc_stage.py')
    $redist = '-'
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        Verify-Publisher $vswhere 'Microsoft Corporation'
        $install = (& $vswhere -latest -products '*' -property installationPath | Select-Object -First 1)
        if ($LASTEXITCODE -ne 0) { throw 'vswhere discovery failed' }
        if ($install) {
            $candidate = Join-Path $install 'VC/Redist/MSVC'
            if (Test-Path -LiteralPath $candidate -PathType Container) { $redist=$candidate }
        }
    }
    # An absent redist is a reported host-dependent baseline, not a portable pass.
    $planJson = & $exe -I -B (Join-Path $py 'vc_stage.py') $stage $arch $redist
    if ($LASTEXITCODE -ne 0) {throw 'VC dependency planning failed'}
    $plan = $planJson | ConvertFrom-Json
    if ($arch -eq 'arm64' -and @($plan.required) -contains 'vcruntime140_1.dll') {
        throw 'ARM64 active image imports quarantined hybrid companion; stop for native dependency qualification'
    }
    if ($plan.mode -ne 'licensed_redist_plan' -or $plan.version -ne '14.52.37025') {throw 'Exact qualified application-local redist required'}
    $vcPins=@{
      'msvcp140.dll'='a7e89c59986607f06e0e2089da757b928ab98374f6fa7e67126a1d54e0ed5d91'
      'msvcp140_1.dll'='8a57e9e55018aa5252448409ea99ae04c6f3d52a4dae9afa36673a218b4a6976'
      'msvcp140_atomic_wait.dll'='6b808d89a4a5db1e5ecfdb8300a659f96f14a51b1a897f5534378147f8dfa2e0'
    }
    if (@($plan.files).Count -ne $vcPins.Count) {throw 'Unexpected VC file count'}
    Write-Host "VC deployment plan: $($plan.mode); version=$($plan.version)" 
    foreach ($src in $plan.files) {
        $name=[IO.Path]::GetFileName($src)
        Verify-PE $src
        Verify-Publisher $src 'Microsoft Corporation'
        if (!$vcPins.ContainsKey($name)) {throw 'Unexpected VC file'}
        Verify-Hash $src $vcPins[$name]
        $dest=Join-Path $bin $name
        if (Test-Path -LiteralPath $dest) {throw 'Unexpected VC file collision'}
        Copy-Item -LiteralPath $src -Destination $dest
        Verify-Hash $dest ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash)
    }
    foreach ($name in $plan.required) {
        $local=Join-Path $py $name
        $native=Join-Path $bin $name
        if ((Test-Path -LiteralPath $local) -or (Test-Path -LiteralPath $native)) {continue}
        $p=Join-Path $env:WINDIR "System32/$name"
        if (!(Test-Path -LiteralPath $p -PathType Leaf)) {throw "Required VC dependency absent: $name"}
        Verify-PE $p
        Verify-Publisher $p 'Microsoft'
        Write-Host "Host-dependent VC runtime: $name $((Get-Item -LiteralPath $p).VersionInfo.FileVersion)"
    }
    & $exe -I -B (Join-Path $py 'inspect_pe.py') $stage $arch (Join-Path $env:WINDIR 'System32')
    if($LASTEXITCODE -ne 0){throw 'PE import inventory failed'}
    # The only additional public artifacts authorized for this test.
    $base='https://github.com/thewh1teagle/kokoro-onnx/releases/download/model-files-v1.1/'
    $pins=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'voice-hashes.json') -Raw | ConvertFrom-Json -AsHashtable
    $sizes=@{'kokoro-v1.0.onnx'=325505369; 'voices-v1.0.bin'=28214398}
    if ($pins.Count -ne $sizes.Count) {throw 'Unexpected voice authorization inventory'}
    foreach ($name in $sizes.Keys) {
        if (!$pins.ContainsKey($name)) {throw 'Missing exact authorized public asset'}
        $path=Join-Path $model $name
        Fetch ($base+$name) $path
        if ((Get-Item -LiteralPath $path).Length -ne $sizes[$name]) {throw 'Public voice artifact size mismatch'}
        Verify-Hash $path $pins[$name]
    }
    # Four exact signed-package build-time libraries are not runtime images.
    # Move only these verified bytes out of the protected load directory.
    $buildOnly=@{
      'onnxruntime.lib'='40a3c29156b63727755af86491d5f9dbd44eb0a46ced687b7441867fa39f524e'
      'onnxruntime_providers_azure.lib'='9de35c52595027741b9d19158ae9e84e5bcd872ae16acf477ba7533da0ac342c'
      'onnxruntime_providers_shared.lib'='cc0a97c8983224ad49cdbead5d503f47975adc4290dca21522c1b25f43dcdf3a'
      'onnxruntime-genai.lib'='14f5d318fb920ca141e603fc4f488324392e93e18e219a2c35b708eeb4e04d34'
    }
    $buildDir=Join-Path $stage 'build-only'
    $null=New-Item -ItemType Directory -Path $buildDir
    foreach($name in $buildOnly.Keys){
        $path=Join-Path $bin $name
        Verify-Hash $path $buildOnly[$name]
        Move-Item -LiteralPath $path -Destination (Join-Path $buildDir $name)
    }
    Write-Host 'Exact four build-only libraries excluded from runtime directory'
    # Keep the test source distinct from exact interpreter files.
    $code=Join-Path $stage 'code'
    $null=New-Item -ItemType Directory -Path $code
    foreach($name in 'inspect_pe.py','vc_stage.py'){
        Move-Item -LiteralPath (Join-Path $py $name) -Destination (Join-Path $code $name)
    }
    $dbg=Join-Path $py '_remote_debugging.pyd'
    if (!(Test-Path -LiteralPath $dbg -PathType Leaf)){throw 'Expected publisher debug member not present'}
    Verify-PE $dbg
    Verify-Publisher $dbg 'Python Software Foundation'
    Write-Host "Public publisher debug component quarantined: $((Get-FileHash -LiteralPath $dbg -Algorithm SHA256).Hash)"
    Move-Item -LiteralPath $dbg -Destination (Join-Path $stage '_remote_debugging.pyd.quarantined')
    # All public dependencies verified before creating the temporary profile.
    Verify-Publisher (Join-Path $py 'pythonw.exe') 'Python Software Foundation'
    foreach($name in 'contained_probe.py','public_voice_demo.py','voice-hashes.json','public_system_receipt.py','public_system_proof.py'){
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $code $name)
    }
    $free=[int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024
    if($free -lt 8GB){throw 'Resource floor not met before confined inference'}
    & $exe -I -B (Join-Path $PSScriptRoot 'outer_job.py') $stage
    if($LASTEXITCODE -ne 0){throw 'Contained public inference failed'}
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
