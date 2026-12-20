param(
    [int]$Interface = 0,
    [string]$Output = "results/stage4_native_tls.pcap",
    [int]$Port = 8399
)
$ErrorActionPreference = "Stop"
$dumpcap = Join-Path $env:ProgramFiles "Wireshark\dumpcap.exe"
if (-not (Test-Path $dumpcap)) {
    $cmd = Get-Command dumpcap.exe -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        Write-Host "Wireshark/dumpcap is not installed. Use the existing USER0 wire capture or install Wireshark with Npcap manually if native capture is required."
        exit 1
    }
    $dumpcap = $cmd.Source
}
if ($Interface -eq 0) {
    & $dumpcap -D
    Write-Host "Choose the Npcap loopback interface number and rerun with -Interface NUMBER."
    exit $LASTEXITCODE
}
if (Test-Path $Output) {
    throw "Output already exists. Choose a new -Output path."
}
$parent = Split-Path -Parent $Output
if ($parent -and -not (Test-Path $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
Write-Host "Capturing only local TCP port $Port. In a separate terminal run stage4_demo.py with --capture-port $Port; stop capture with Ctrl+C afterward."
& $dumpcap -i $Interface -f "tcp and host 127.0.0.1 and port $Port" -P -w $Output
