$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$env:VIRTUAL_ENV = Join-Path $ProjectRoot ".venv"
$env:Path = "$env:VIRTUAL_ENV\Scripts;$env:Path"

foreach ($NpcapPath in @("C:\Windows\System32\Npcap", "C:\Windows\SysWOW64\Npcap")) {
    if (Test-Path -LiteralPath $NpcapPath) {
        $env:Path = "$NpcapPath;$env:Path"
    }
}

$Python = Join-Path $env:VIRTUAL_ENV "Scripts\python.exe"
if (-not (Test-Path -LiteralPath $Python)) {
    Write-Error "Missing project virtual environment: $env:VIRTUAL_ENV"
    exit 1
}

& $Python (Join-Path $ProjectRoot "UI.py")
exit $LASTEXITCODE
