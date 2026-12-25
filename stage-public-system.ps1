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

    # No new package or model downloads. Only exact existing public CPython.
    $script=Join-Path $PWD 'public_system_proof.py'
    $rule='PublicSystemProof-'+[guid]::NewGuid().ToString('N')
    $baseline=[Net.Sockets.TcpClient]::new()
    try {
       $task=$baseline.ConnectAsync('1.1.1.1',443)
       if(!$task.Wait(5000) -or !$baseline.Connected){throw 'Public TCP baseline unavailable'}
    } finally {$baseline.Dispose()}
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Program $exe -Action Block -Profile Any | Out-Null
    $actual=Get-NetFirewallRule -Name $rule; $filter=$actual | Get-NetFirewallApplicationFilter
    if($actual.Enabled -ne 'True' -or $actual.Action -ne 'Block' -or $actual.Direction -ne 'Outbound' -or $filter.Program -ne $exe){throw 'Process-specific outbound block readback failed'}
    $networkCode='import socket,sys; s=socket.socket(); s.settimeout(5); r=s.connect_ex(("1.1.1.1",443)); s.close(); print("PUBLIC_NETWORK_PROBE",r,flush=True); sys.exit(0 if r==10013 else 1)'
    & $exe -I -S -B -c $networkCode
    if($LASTEXITCODE -ne 0){throw 'Exact process outbound denial unverified'}
    & $exe -I -S -B $script
    if($LASTEXITCODE -ne 0){throw 'Native system image proof refused mandatory checks'}
} finally {
    if($rule){Remove-NetFirewallRule -Name $rule -ErrorAction Stop}
    if(Test-Path -LiteralPath $stage){Remove-Item -LiteralPath $stage -Recurse -Force}
}
