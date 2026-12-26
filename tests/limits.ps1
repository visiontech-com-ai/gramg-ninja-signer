# powershell -ExecutionPolicy Bypass -File tests\limits.ps1 [-Exe <GramGNinjaSigner.exe>]
# What the helper refuses, and what it does not leave behind. Made-up data only; no key, no token, nothing installed.
#   1. a file nested too deep is refused in words (before: it ended the program, so nothing came back)
#   2. an ordinary file is still read, and the limit is not near what an FTO needs
#   3. a PIN text is blanked in memory after it was taken, also when it is refused, and the held copy is right
param([string]$Exe = (Join-Path $PSScriptRoot "..\GramGNinjaSigner.exe"))
$ErrorActionPreference = "Stop"
$bad = 0
function Say($ok, $what) { if ($ok) { "ok    $what" } else { "FAIL  $what"; $script:bad++ } }

$asm = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Resolve-Path $Exe)))
$signer = $asm.GetType("GramGNinja.SignerApp.Signer")
$pin = $asm.GetType("GramGNinja.SignerApp.Pin")
$prog = $asm.GetType("GramGNinja.SignerApp.Program")

# the error's code, or "read"
function Read-Fto([int]$depth) {
    $x = ("<a>" * $depth) + "1" + ("</a>" * $depth)
    try { [void]$signer.GetMethod("Load").Invoke($null, @(, [Text.Encoding]::UTF8.GetBytes($x))); return "read" }
    catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; return "$($e.Code): $($e.Message)" }
}
Say ((Read-Fto 10) -eq "read") "10 levels are read"
Say ((Read-Fto 60) -eq "read") "60 levels are read"
Say ((Read-Fto 100) -like "badxml: *too deep*") "100 levels are refused"
Say ((Read-Fto 20000) -like "badxml: *too deep*") "20,000 levels are refused, and the program goes on"

$private = [Reflection.BindingFlags]"NonPublic,Static"
$msg = $prog.GetMethod("PinMsg", $private)
function Send-Pin([string]$p) {
    $d = [System.Collections.Generic.Dictionary[string, object]]::new()   # New-Object would hand over a wrapped one
    $d["pin"] = $p
    try { return [string]$msg.Invoke($null, [object[]]@(, $d))["pin"] }
    catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; return "$($e.Code): $($e.Message)" }
}
# made at run time: a text written in this script would be shared with the script itself
$p = -join (1..6 | ForEach-Object { [char](48 + $_) })
Say ((Send-Pin $p) -eq "held") "a PIN is held"
$took = -join $pin.GetMethod("Take").Invoke($null, @())
Say ($took -eq (-join (1..6))) "the held copy is right"
Say ($p.Length -eq 6 -and $p.Trim([char]0) -eq "") "its text is blank afterwards"
$long = -join (1..40 | ForEach-Object { "7" })
Say ((Send-Pin $long) -like "badmsg: *too long*") "a PIN of 40 characters is refused"
Say ($long.Trim([char]0) -eq "") "and its text is blank too"
if ($bad) { "$bad failed"; exit 1 }
"all fine"
