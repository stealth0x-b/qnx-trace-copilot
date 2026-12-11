$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$ws = Join-Path $root "workspace\verifica_porte"
New-Item -ItemType Directory -Force -Path $ws | Out-Null

function Snap {
  $t = Get-NetTCPConnection -State Listen | ForEach-Object { "TCP $($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess)" }
  $u = Get-NetUDPEndpoint | ForEach-Object { "UDP $($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess)" }
  @($t) + @($u) | Sort-Object -Unique
}

$prima = Snap

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = "python"
$psi.Arguments = "-m qtc --workspace `"$ws`" --sim"
$psi.UseShellExecute = $false
$psi.WorkingDirectory = $root
$psi.FileName = (Get-Command python).Source
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = [System.Diagnostics.Process]::Start($psi)

$code = '// qtc-sim: hog\nint main(void){for(;;){}}'
$msgs = @(
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verifica","version":"1"}}}',
 '{"jsonrpc":"2.0","method":"notifications/initialized"}',
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
 ('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"qnx_write_source","arguments":{"name":"rogue","code":"' + $code + '"}}}'),
 '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"qnx_build","arguments":{"name":"rogue"}}}',
 '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"qnx_start","arguments":{"name":"rogue"}}}',
 '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"qnx_trace","arguments":{"seconds":2}}}'
)
foreach ($m in $msgs) { $p.StandardInput.WriteLine($m) }
$p.StandardInput.Flush()
$risposte = @()
for ($i = 0; $i -lt 6; $i++) { $risposte += $p.StandardOutput.ReadLine() }

if ($p.HasExited) { "ERRORE: " + $p.StandardError.ReadToEnd() }
$durante = Snap
$propri = @(Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue) + @(Get-NetUDPEndpoint -OwningProcess $p.Id -ErrorAction SilentlyContinue)
$vivo = -not $p.HasExited

$p.StandardInput.Close()
$p.WaitForExit(10000) | Out-Null
if (-not $p.HasExited) { $p.Kill() }

$nuove = Compare-Object $prima $durante | Where-Object SideIndicator -eq "=>" | ForEach-Object InputObject
$nuoveServer = $nuove | Where-Object { $_ -match "pid=$($p.Id)$" }

"Server vivo durante il controllo: $vivo (pid $($p.Id))"
"Risposte ricevute: $(@($risposte | Where-Object { $_ }).Count) su 6"
"Analisi trovata: $([bool]($risposte -join ' ' -match 'CPU hog'))"
"Connessioni/porte del server: $($propri.Count)"
"Porte nuove del server: $(@($nuoveServer).Count)"
"Porte nuove di altri programmi nello stesso momento: $(@($nuove).Count - @($nuoveServer).Count)"
$nuove | ForEach-Object { "  $_" }

