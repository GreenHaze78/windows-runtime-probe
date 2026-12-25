$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'
$arch = $env:PROBE_ARCH
if ($arch -notin 'x64','arm64') { throw "Unknown architecture" }
if (($env:RUNNER_ARCH -ne $arch.ToUpperInvariant()) -or ($env:RUNNER_OS -ne 'Windows')) { throw "Runner architecture mismatch" }
$sys = Get-CimInstance Win32_OperatingSystem
$machine = Get-CimInstance Win32_ComputerSystem
$available = [int64]$sys.FreePhysicalMemory * 1024
$disk = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
Write-Host "OS=$($sys.Caption); version=$($sys.Version); runner=$env:RUNNER_ARCH; availableRAM=$available; totalRAM=$($machine.TotalPhysicalMemory); logicalCPU=$($machine.NumberOfLogicalProcessors); freeDisk=$($disk.AvailableFreeSpace)"
if ($available -lt 8GB -or $disk.AvailableFreeSpace -lt 8GB) { throw "Resource floor not met before download" }
$stage = Join-Path $env:RUNNER_TEMP ("public-runtime-" + [guid]::NewGuid().ToString('N'))
$bin = Join-Path $stage 'runtime'
$archives = Join-Path $stage 'archives'
$py = Join-Path $stage 'python'
$null = New-Item -ItemType Directory -Path $stage,$bin,$archives,$py
$rule = $null
$scopedEgressVerified = $false
function Verify-Hash([string]$Path,[string]$Expected) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) { throw "Hash mismatch: $([IO.Path]::GetFileName($Path))" }
    Write-Host "SHA256 $([IO.Path]::GetFileName($Path)) $actual"
}
function Fetch([string]$Url,[string]$Path) {
    & ((Get-Command curl.exe -CommandType Application|Select-Object -First 1).Source) --fail --location --silent --show-error --retry 1 --connect-timeout 30 --max-time 900 --proto '=https' --proto-redir '=https' --output $Path $Url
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


    $dbg=Join-Path $py '_remote_debugging.pyd'
    if (!(Test-Path -LiteralPath $dbg -PathType Leaf)){throw 'Expected publisher debug member absent'}
    Verify-PE $dbg
    Verify-Publisher $dbg 'Python Software Foundation'
    Move-Item -LiteralPath $dbg -Destination (Join-Path $stage '_remote_debugging.pyd.quarantined')
    Verify-Publisher (Join-Path $py 'pythonw.exe') 'Python Software Foundation'
    $vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    Verify-Publisher $vswhere 'Microsoft Corporation'
    $install=(& $vswhere -latest -products '*' -property installationPath | Select-Object -First 1)
    if($LASTEXITCODE -ne 0 -or -not $install){throw 'No verified preinstalled redist'}
    $redist=Join-Path $install "VC/Redist/MSVC/14.52.37025/$arch"
    $vcPins=if($arch -eq 'x64'){ @{
      'msvcp140.dll'='59d325227321d52b9a523ea401ce6787a5d59f78229a0ff3a6f124e5d3445685'
      'msvcp140_1.dll'='1c6522f4d005539109aa040f063659704bfda94a224142f50942573cfbcf7ec9'
      'msvcp140_atomic_wait.dll'='8b10c6bd4c3c427ce7c8be96ef0fef0f8187bc236962be62a03caef834b37dcd'
    }}else{@{
      'msvcp140.dll'='a7e89c59986607f06e0e2089da757b928ab98374f6fa7e67126a1d54e0ed5d91'
      'msvcp140_1.dll'='8a57e9e55018aa5252448409ea99ae04c6f3d52a4dae9afa36673a218b4a6976'
      'msvcp140_atomic_wait.dll'='6b808d89a4a5db1e5ecfdb8300a659f96f14a51b1a897f5534378147f8dfa2e0'
    }}
    foreach($name in $vcPins.Keys){
       $f=@(Get-ChildItem -LiteralPath $redist -Recurse -File -Filter $name | Where-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -eq $vcPins[$name] })
       if($f.Count -ne 1){throw "No unique exact licensed redist $name"}
       Verify-PE $f[0].FullName;Verify-Publisher $f[0].FullName 'Microsoft Corporation';Verify-Hash $f[0].FullName $vcPins[$name]
       Copy-Item -LiteralPath $f[0].FullName -Destination (Join-Path $bin $name)
       Verify-Hash (Join-Path $bin $name) $vcPins[$name]
    }
    & (Join-Path $PSScriptRoot "build-pydantic-core.ps1") -Python $exe -Root $stage -Arch $arch
    if(!(Test-Path -LiteralPath (Join-Path $stage "rebuilt-core.pyd"))){throw "Exact rebuilt source library absent"}
    $pinAll=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'public-pins.json') -Raw|ConvertFrom-Json -AsHashtable
    $pins=$pinAll[$arch]
    if($pins.Count -ne 48){throw 'Exact public package scope differs'}
    [long]$total=0
    foreach($name in $pins.Keys){
       $r=$pins[$name]
       if($name -eq 'pydantic-core'){continue}
       $uri=[uri]$r.url
       if($uri.Scheme -ne 'https' -or $uri.Host -notin ('files.pythonhosted.org','github.com','conda.anaconda.org')){throw 'Unexpected public publisher'}
       $total+=[long]$r.size
       $max=if($arch -eq 'x64'){56993811}else{49522043}
       if($total -gt $max){throw 'Public package size ceiling'}
       $target=Join-Path $archives $r.filename
       if(Test-Path -LiteralPath $target){throw 'Duplicate archive'}
       Fetch $r.url $target
       if((Get-Item -LiteralPath $target).Length -ne $r.size){throw 'Exact public archive length mismatch'}
       Verify-Hash $target $r.sha256
    }
    $max-= [long]$pins['pydantic-core'].size
    if($total -ne $max){throw 'Exact remaining 47 prequalified archive scope differs'}
    $code=Join-Path $stage 'code';New-Item -ItemType Directory -Path $code | Out-Null
    foreach($name in 'contained_probe.py','public_nlp_demo.py','stage_public_nlp.py','inspect_pe.py','public-pins.json'){
       Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $code $name)
    }
    $free=[int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory*1024
    if($free -lt 8GB){throw 'Resource floor before public stage'}
    $stageResult=& $exe -I -S -B (Join-Path $code 'stage_public_nlp.py') $arch $archives (Join-Path $stage 'nlp') (Join-Path $code 'nlp-manifest.json')
    if($LASTEXITCODE -ne 0){throw 'Exact static public stage failed'}
    $result=($stageResult -join [Environment]::NewLine)|ConvertFrom-Json
    if($result.files -lt 4200 -or $result.files -gt 5000 -or $result.bytes -lt 160MB -or $result.bytes -gt 256MB){throw 'Unexpected exact staged public file inventory'}
    Verify-Hash (Join-Path $code 'nlp-manifest.json') $result.manifest_sha256
    $auditRaw = Get-Content -LiteralPath (Join-Path $stage 'native-import-audit.json') -Raw
    $audit = $auditRaw | ConvertFrom-Json
    if ($audit.all_resolved -ne $true -or $audit.images -lt 80 -or $audit.images -gt 200) { throw 'Native dependency closure not qualified' }
    Write-Host "PUBLIC_NATIVE_IMPORT_INVENTORY $auditRaw"

    $free=[int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory*1024
    if($free -lt 8GB){throw 'Resource floor before confined child'}
    & $exe -I -S -B (Join-Path $PSScriptRoot 'outer_job.py') $stage $result.manifest_sha256
    if($LASTEXITCODE -ne 0){throw 'Confined public NLP qualification failed'}
    # Only after successful confined qualification: bounded public-only transfer.
    $transfer=Join-Path $env:RUNNER_TEMP ('public-pydantic-transfer-'+$arch)
    if(Test-Path -LiteralPath $transfer){throw 'Temporary transfer location exists'}
    $null=New-Item -ItemType Directory -Path $transfer
    $output=Join-Path $transfer ('public-pydantic-core-'+$arch+'.zip')
    & $exe -I -S -B (Join-Path $PSScriptRoot 'export_qualified_core.py') $stage $PSScriptRoot $arch $output
    if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $output -PathType Leaf)){throw 'Public transfer export failed'}
    if((Get-Item -LiteralPath $output).Length -gt 16MB){throw 'Public transfer exceeds authorization ceiling'}
    Write-Host ('PUBLIC_TRANSFER_SHA256 '+(Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant()+' '+(Get-Item -LiteralPath $output).Length)
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
