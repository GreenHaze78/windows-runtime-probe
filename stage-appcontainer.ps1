$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ProgressPreference='SilentlyContinue'
if ($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64') {throw 'Native standard x64 Windows runner required'}
$os=Get-CimInstance Win32_OperatingSystem
$sys=Get-CimInstance Win32_ComputerSystem
$free=[int64]$os.FreePhysicalMemory*1024
$disk=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
Write-Host "OS=$($os.Caption); version=$($os.Version); RAM=$($sys.TotalPhysicalMemory); available=$free; CPUs=$($sys.NumberOfLogicalProcessors); freeDisk=$($disk.AvailableFreeSpace)"
if ($free -lt 8GB -or $disk.AvailableFreeSpace -lt 1GB) {throw 'Resource floor not met'}
$root=Join-Path $env:RUNNER_TEMP ('public-appcontainer-'+[guid]::NewGuid().ToString('N'))
$app=Join-Path $root 'app'
$null=New-Item -ItemType Directory -Path $root,$app
try {
 $zip=Join-Path $root 'public-python.zip'
 & curl.exe -fLSs --retry 1 --max-time 180 --max-filesize 40000000 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-amd64.zip' -o $zip
 if ($LASTEXITCODE -ne 0) {throw 'CPython public download failed'}
 if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964') {throw 'Pinned interpreter archive mismatch'}
 $z=[IO.Compression.ZipFile]::OpenRead($zip)
 try {
   $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
   $total=0L
   if ($z.Entries.Count -gt 64) {throw 'Unexpected Python membership'}
   foreach($e in $z.Entries){
     if ($e.FullName -notmatch '^[A-Za-z0-9_.-]{1,120}$' -or $e.FullName -in '.','..' -or !$seen.Add($e.FullName)) {throw 'Unsafe or duplicate Python archive member'}
     $total+=$e.Length
     if ($total -gt 50MB) {throw 'Python archive exceeds bound'}
   }
   foreach($e in $z.Entries){
     if ($e.Name -eq '_remote_debugging.pyd') {continue}
     [IO.Compression.ZipFileExtensions]::ExtractToFile($e,(Join-Path $app $e.Name),$false)
   }
 } finally {$z.Dispose()}
 foreach($f in Get-ChildItem -LiteralPath $app -File | Where-Object {$_.Extension -in '.dll','.exe','.pyd'}) {
   $bytes=[IO.File]::ReadAllBytes($f.FullName)
   if ($bytes.Length -lt 256 -or $bytes[0] -ne 77 -or $bytes[1] -ne 90) {throw 'Invalid native image'}
   $at=[BitConverter]::ToInt32($bytes,60)
   if ($at -lt 64 -or $at -gt $bytes.Length-26 -or [BitConverter]::ToUInt32($bytes,$at) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes,$at+4) -ne 0x8664) {throw 'Non-x64 native image'}
 }
 foreach($n in 'python.exe','pythonw.exe','python314.dll'){
   $s=Get-AuthenticodeSignature -LiteralPath (Join-Path $app $n)
   if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'Python Software Foundation') {throw 'Untrusted Python publisher'}
 }
 $gui=[IO.File]::ReadAllBytes((Join-Path $app 'pythonw.exe'))
 $pe=[BitConverter]::ToInt32($gui,60)
 if ([BitConverter]::ToUInt16($gui,$pe+24+68) -ne 2) {throw 'Expected GUI subsystem'}
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'appcontainer_probe.py') -Destination (Join-Path $app 'appcontainer_probe.py')
 & (Join-Path $app 'python.exe') -I -B (Join-Path $app 'appcontainer_probe.py') $root
 if ($LASTEXITCODE -ne 0) {throw "Public AppContainer test failed: $LASTEXITCODE"}
} finally {
 # Only the unique disposable runner test directory; no host ACL or policy changes.
 if (Test-Path -LiteralPath $root) {Remove-Item -LiteralPath $root -Recurse -Force}
}
