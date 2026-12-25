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
if ($available -lt 8GB -or $disk.AvailableFreeSpace -lt 10GB) { throw "Resource floor not met before download" }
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
    $base='https://huggingface.co/microsoft/Phi-4-mini-instruct-onnx/resolve/9b9010e414c555d094141b5bb8da092ebe8f79fa/cpu_and_mobile/cpu-int4-rtn-block-32-acc-level-4/'
    $pins=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'model-hashes.json') -Raw | ConvertFrom-Json -AsHashtable
    foreach($name in $pins.Keys) {
        if($name -notmatch '^[a-z0-9_.]+$'){throw 'Unexpected model name'}
        $path=Join-Path $model $name
        Fetch ($base+$name) $path
        Verify-Hash $path $pins[$name]
    }
    # No third-party model Python or custom ops. Only pinned model files staged.
    # Host network is required for runner orchestration. This first baseline
    # discloses local inference; no verified offline containment is claimed.
    $env:ORT_DISABLE_TELEMETRY='1'
    $env:PYTHONDONTWRITEBYTECODE='1'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'probe.py') -Destination (Join-Path $py 'probe.py')
    # Add protection only on this disposable runner, scoped to the verified
    # Python program. Never disable the firewall, NIC or runner control channel.
    try {
        $null = Get-Command New-NetFirewallRule -ErrorAction Stop
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if (!$profiles.Count -or @($profiles | Where-Object {$_.Enabled -ne 'True'}).Count) {throw 'Firewall profiles not all enabled'}
        $ip = (Resolve-DnsName github.com -Type A -ErrorAction Stop | Where-Object IPAddress | Select-Object -First 1 -ExpandProperty IPAddress)
        if (!$ip){throw 'No public baseline address'}
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'network_witness.py') -Destination (Join-Path $py 'network_witness.py')
        $witness = Join-Path $py 'network_witness.py'
        & $exe -I -B $witness $ip
        if($LASTEXITCODE -ne 0){throw 'No successful baseline TCP witness'}
        $rule = 'PublicRuntimeProbe-' + [guid]::NewGuid().ToString('N')
        $null = New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Program $exe -Profile Any -RemoteAddress Any -Protocol Any -Enabled True
        $effective = Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule
        $filter = $effective | Get-NetFirewallApplicationFilter
        if($effective.Action -ne 'Block' -or $effective.Direction -ne 'Outbound' -or $effective.Enabled -ne 'True' -or $filter.Program -ne $exe){throw 'Scoped outbound rule is not effective'}
        & $exe -I -B $witness $ip
        if($LASTEXITCODE -ne 1){throw 'Direct TCP post-rule denial not demonstrated'}
        $scopedEgressVerified = $true
        Write-Host 'Direct process outbound block is effective; same-executable TCP witness was denied after successful baseline. Whole-host offline isolation is NOT established.'
    } catch {
        throw ('Process-specific outbound restriction required for this probe: '+$_.Exception.Message)
    }
    $prompt1='Name the color of a clear daytime sky. Answer with one word.'
    $prompt2='What is 7 plus 5? Answer with a number.'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'supervise.py') -Destination (Join-Path $py 'supervise.py')
    $index=0
    foreach($prompt in $prompt1,$prompt2,$prompt1){
        $free=[int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024
        if($free -lt 8GB){throw "Resource floor not met before inference"}
        $out=Join-Path $stage "probe-$index.log"
        $cap=[int64][Math]::Min(10GB,$free-2GB)
        & $exe -I -B (Join-Path $py 'supervise.py') $stage $arch $prompt $out $cap
        $code=$LASTEXITCODE
        if($code -ne 0){throw "Inference/exit failed ($code)"}
        $lines=Get-Content -LiteralPath $out
        if (@($lines | Where-Object {$_ -eq 'PUBLIC_MEMORY_CONFIG_MODEL_CREATED'}).Count -ne 1 -or @($lines | Where-Object {$_ -eq 'PUBLIC_READ_ONLY_MAPPINGS_CLOSED'}).Count -ne 1 -or @($lines | Where-Object {$_ -eq 'PUBLIC_LOADED_PATHS_MATCH'}).Count -ne 2) {throw 'Memory-only mapping or exact loaded paths not demonstrated'}
        $index++
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'qualify_results.py') -Destination (Join-Path $py 'qualify_results.py')
    & $exe -I -B (Join-Path $py 'qualify_results.py') $stage
    if($LASTEXITCODE -ne 0){throw 'Qualification result evidence invalid'}
    Write-Host ('Three independent processes exited successfully. Local inference; verified scoped direct egress restriction='+$scopedEgressVerified+'; whole-host offline NOT verified.')

} finally {
    if ($rule) {
        $created = Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
        if ($created) {Remove-NetFirewallRule -Name $rule -ErrorAction Stop}
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
}
