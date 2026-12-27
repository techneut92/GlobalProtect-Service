#Requires -Version 7 -RunAsAdministrator
<#
.SYNOPSIS
Tries the release program of the service on this computer: installed, updated from another folder, put back when the
new one does not run, and removed.

.DESCRIPTION
It uses the names of the real service, so it stops when GP Client or its service is here already. Run it on a computer
that is thrown away, such as a runner of GitHub. It needs the Rust of this repository, and makes no tunnel.

.EXAMPLE
packaging\tests\windows\service.ps1 -Program gpservice-1.9.1-x64.exe -Version '1.9.1 (0123456789)'
#>
param(
  [Parameter(Mandatory)][string]$Program,
  # What it has to say after its name.
  [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
$name = 'io.github.techneut92.GPService'
$folder = "$env:ProgramFiles\GP Client"
$installed = "$folder\gpservice.exe"
$data = "$env:ProgramData\GP Client"
$Program = (Resolve-Path $Program).Path
if ((Test-Path $folder) -or (Test-Path $data) -or (Get-Service $name -ErrorAction Ignore)) {
  throw 'GP Client is on this computer, or something is left of it'
}
$work = (New-Item -ItemType Directory "$([IO.Path]::GetTempPath())gpservice-$PID").FullName

# A program that Windows cannot start would show a box, and nobody is here to close it.
Add-Type -Namespace Native -Name Errors -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);'
[Native.Errors]::SetErrorMode(0x8003) | Out-Null

function Invoke-Service([string]$Path, [string]$Command, [int[]]$Expected = 0) {
  Write-Host "$(Split-Path $Path -Leaf) $Command"
  & $Path $Command 2>&1 | ForEach-Object { Write-Host "  $_" }
  if ($LASTEXITCODE -notin $Expected) { throw "$Path $Command ended with $LASTEXITCODE, and not with $Expected" }
}

function Test-Starts([string]$Path, [string[]]$Arguments) {
  try { & $Path @Arguments *>&1 | Out-Null; $LASTEXITCODE -eq 0 } catch { $false }
}

# The service runs from `From`, a file with the same content, and an update left nothing.
function Assert-Service([string]$From, [string]$After) {
  $found = Get-CimInstance Win32_Service -Filter "Name='$name'"
  if ($found.State -ne 'Running') { throw "After $After the service is '$($found.State)'" }
  if ($found.PathName -ne "`"$installed`" service") { throw "After $After Windows starts $($found.PathName)" }
  $runs = (Get-Process -Id $found.ProcessId).Path
  if ($runs -ne $installed) { throw "After $After the service runs from $runs" }
  Assert-Program $From $After
}

function Assert-Program([string]$From, [string]$After) {
  if ((Get-FileHash $installed).Hash -ne (Get-FileHash $From).Hash) { throw "After $After another program is there" }
  $left = (Get-ChildItem $folder -Force).Name | Where-Object { $_ -ne 'gpservice.exe' }
  if ($left) { throw "After $After there is still $left" }
}

# What is behind the end of a program changes nothing in how it runs.
function New-Copy([string]$From, [string]$To) {
  Copy-Item $From $To
  Add-Content $To -Value ([byte[]]1) -AsByteStream
  $To
}

# After a crash Windows starts the service again when it likes, also in between here.
function Set-Program([string]$From) {
  for ($try = 1; ; $try++) {
    try {
      Stop-Service $name
      Copy-Item $From $installed
      return
    } catch {
      if ($try -eq 30) { throw }
      Start-Sleep 1
    }
  }
}

function New-Folder([string]$Name) { (New-Item -ItemType Directory "$work\$Name").FullName }

# Windows remembers whether an administrator made a junction, so this takes a user who is none.
function New-LinkOfUser([string]$To) {
  $user = "gpservice-$PID"
  # Of more than 14 characters net asks whether that is right.
  $password = "aA1!$([guid]::NewGuid().ToString('N').Substring(0, 10))"
  $place = New-Folder 'user'
  $link = "$place\link"
  net user $user $password /add | Out-Null
  if ($LASTEXITCODE) { throw "The user $user cannot be made" }
  icacls $place /grant "${user}:(OI)(CI)F" | Out-Null
  $start = @{
    Credential = [pscredential]::new($user, (ConvertTo-SecureString $password -AsPlainText -Force))
    WorkingDirectory = $env:SystemRoot
    LoadUserProfile = $false
    WindowStyle = 'Hidden'
  }
  Start-Process "$env:SystemRoot\System32\cmd.exe" "/c mklink /J `"$link`" `"$To`"" -Wait @start
  net user $user /delete | Out-Null
  if (-not (Test-Path "$link\*")) { throw 'The user cannot make a link' }
  $link
}

$answer = (& $Program --version | Out-String).Trim()
if ($answer -ne "gpservice $Version") { throw "--version says '$answer', and not 'gpservice $Version'" }
$bytes = [IO.File]::ReadAllBytes($Program)
$text = [Text.Encoding]::Latin1.GetString($bytes)
if ($text -match '(?i)(vcruntime|msvcp)\d+|api-ms-win-crt') { throw "It needs $($Matches[0]), so it is built without crt-static" }
# The messages of a crash name the source, and OpenSSL the folder that it was built in.
if ($text.Replace('/', '\').Contains($env:USERPROFILE, 'OrdinalIgnoreCase')) { throw 'It holds the path of the folder of a user' }

# The folder of the update is one where every program of the user can write. First it has to catch a program that is
# linked as usual, and so does a manifest beside it.
Push-Location $PSScriptRoot
rustc --edition 2024 --crate-type cdylib -C panic=abort -C link-arg=/ENTRY:DllMain -o "$work\trap.dll" trap.rs
if ($LASTEXITCODE) { throw 'rustc does not make the trap' }
'fn main() {}' | rustc -o "$work\plain.exe" -
if ($LASTEXITCODE) { throw 'rustc does not make a plain program' }
Pop-Location
if (-not (Test-Starts "$work\plain.exe")) { throw 'The plain program does not start' }
$manifest = New-Folder 'manifest'
Copy-Item "$work\plain.exe" $manifest
Set-Content "$manifest\plain.exe.manifest" 'a trap'
if (Test-Starts "$manifest\plain.exe") { throw 'A manifest beside a program is no trap' }
$traps = New-Folder 'traps'
foreach ($dll in [IO.Directory]::EnumerateFiles("$env:SystemRoot\System32", '*.dll')) {
  [IO.File]::Copy("$work\trap.dll", "$traps\$([IO.Path]::GetFileName($dll))")
}
Copy-Item "$work\plain.exe" $traps
if (Test-Starts "$traps\plain.exe") { throw 'A DLL beside a program is no trap' }
$new = "$traps\$(Split-Path $Program -Leaf)"
Copy-Item $Program $new
Set-Content "$new.manifest" 'a trap'
Set-Content "$new.local" ''
$answer = (& $new --version | Out-String).Trim()
if ($answer -ne "gpservice $Version") {
  # Each in a folder of its own says which. That takes a few minutes.
  $loaded = foreach ($dll in Get-ChildItem $traps -Filter *.dll) {
    $alone = New-Folder "alone\$($dll.BaseName)"
    New-Item -ItemType HardLink "$alone\gpservice.exe" -Target $new | Out-Null
    Copy-Item $dll $alone
    if (-not (Test-Starts "$alone\gpservice.exe" '--version')) { $dll.Name }
  }
  throw "It loads what is beside it: $($loaded -join ', ')"
}

# Without its pipe no service starts. All else in this one works, the update too.
$broken = "$work\broken.exe"
$access = 'D:P(D;;FA;;;NU)'
if (-not $text.Contains($access)) { throw "The access list of the pipe is not in the program as $access" }
[IO.File]::WriteAllBytes($broken, [Text.Encoding]::Latin1.GetBytes($text.Replace($access, $access.Replace('D:', 'X:'))))

try {
  Invoke-Service $new update 1
  if (Test-Path $folder) { throw 'An update without a service made something' }

  New-Item -ItemType Directory $folder | Out-Null
  $first = New-Copy $Program "$work\first.exe"
  Copy-Item $first $installed
  Invoke-Service $installed install
  Assert-Service $first 'its installation'

  # Such a link can lead to another program once this one runs.
  $link = New-LinkOfUser $traps
  $linked = "$link\$(Split-Path $new -Leaf)"
  Invoke-Service $linked '--version'
  Invoke-Service $linked update 1
  Assert-Service $first 'an update through a link of a user'
  [IO.Directory]::Delete($link)

  Invoke-Service $new update
  Assert-Service $new 'an update'
  Invoke-Service $new update
  Assert-Service $new 'an update to the same version'
  Invoke-Service $installed update
  Assert-Service $new 'an update with the program that is there'

  Invoke-Service $broken update 1
  Assert-Service $new 'an update that does not start'

  # Windows starts it again a moment later, which can be in the middle of the update.
  Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId -Force
  Invoke-Service $first update
  Assert-Service $first 'an update after a crash'

  # Started as GP Client does it, without a window. The handle keeps the exit code.
  $both = 1..2 | ForEach-Object { Start-Process $new update -PassThru -WindowStyle Hidden }
  $both.Handle | Out-Null
  $codes = $both | ForEach-Object {
    if (-not $_.WaitForExit(120000)) { throw 'One of two updates at once does not end' }
    $_.ExitCode
  }
  if (0 -notin $codes -or ($codes | Where-Object { $_ -notin 0, 1 })) { throw "Two updates at once ended with $codes" }
  Assert-Service $new 'two updates at once'

  # What the power can leave.
  Set-Content "$installed.new" 'half a program'
  Copy-Item $first "$installed.old"
  Set-Content "$installed.lock" ''
  Invoke-Service $installed install
  Assert-Service $new 'an installation over an update that was cut off'

  # Neither the new one nor the last one starts.
  Set-Program $broken
  Invoke-Service (New-Copy $broken "$work\broken-too.exe") update 3
  Assert-Program $broken 'an update that leaves no service'
  Invoke-Service $new update
  Assert-Service $new 'an update that repairs the service'

  Invoke-Service $installed uninstall
  # It goes when Windows itself does not look at it any more.
  for ($try = 1; Get-Service $name -ErrorAction Ignore; $try++) {
    if ($try -eq 20) { throw 'The service is still there' }
    Start-Sleep -Milliseconds 500
  }
  if (Test-Path $data) { throw "$data is still there" }
  Assert-Program $new 'the removal'
} catch {
  Get-ChildItem "$data\logs" -File -ErrorAction Ignore | Get-Content | ForEach-Object { Write-Host "  log: $_" }
  throw
}
Remove-Item $folder, $work -Recurse
Write-Host 'The service on Windows: all checks passed'
