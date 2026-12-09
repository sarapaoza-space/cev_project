# Local web server for the Fortinet CVE Checker (http://localhost:8765).
# Serves index.html/data.js and runs update-data.ps1 when the "Update" button is pressed.
# Usage: powershell -ExecutionPolicy Bypass -File server.ps1 [-NoBrowser] [-Port 8765]
param([int]$Port = 8765, [switch]$NoBrowser)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'update.log'
$stopFlag = Join-Path $here 'stop.flag'
$lcLog = Join-Path $here 'update-lifecycle.log'
$lcStopFlag = Join-Path $here 'stop-lifecycle.flag'

# Clean previous flags
Remove-Item $stopFlag -ErrorAction SilentlyContinue
Remove-Item $lcStopFlag -ErrorAction SilentlyContinue

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$Port/")
try {
    $listener.Start()
} catch {
    Write-Host "Port $Port is already in use or cannot be opened. Error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Fortinet CVE Checker Server running at http://localhost:$Port/" -ForegroundColor Green
Write-Host " Press Ctrl+C in this console to stop the server." -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not $NoBrowser) {
    Start-Process "http://localhost:$Port/"
}

$proc = $null
$lcProc = $null

function Send($ctx, [byte[]]$bytes, $type, [int]$status = 200) {
    $ctx.Response.StatusCode = $status
    $ctx.Response.ContentType = $type
    $ctx.Response.Headers.Add('Cache-Control', 'no-store, no-cache, must-revalidate')
    $ctx.Response.Headers.Add('Access-Control-Allow-Origin', '*')
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}

function SendJson($ctx, $obj, [int]$status = 200) {
    $json = $obj | ConvertTo-Json -Compress
    Send $ctx ([Text.Encoding]::UTF8.GetBytes($json)) 'application/json; charset=utf-8' $status
}

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $path = $ctx.Request.Url.AbsolutePath
        $method = $ctx.Request.HttpMethod
        try {
            if ($path -eq '/api/update' -and $method -eq 'POST') {
                if (-not $proc -or $proc.HasExited) {
                    Remove-Item $stopFlag -ErrorAction SilentlyContinue
                    $cmd = "& '$here\update-data.ps1' *>&1 | Out-File -Encoding utf8 '$log'"
                    $proc = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd
                    SendJson $ctx @{ started = $true; message = 'Update process started' }
                } else {
                    SendJson $ctx @{ started = $false; message = 'Update process is already running' }
                }
            }
            elseif ($path -eq '/api/stop' -and $method -eq 'POST') {
                Set-Content -Path $stopFlag -Value 'stop' -Encoding UTF8 -Force
                $killed = $false
                if ($proc -and -not $proc.HasExited) {
                    # Give it a moment to stop gracefully, then kill if needed
                    Start-Sleep -Milliseconds 600
                    if (-not $proc.HasExited) {
                        try {
                            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                            $killed = $true
                        } catch {}
                    }
                }
                Add-Content -Path $log -Value "`n[INFO] Stopped by user request at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding UTF8 -ErrorAction SilentlyContinue
                SendJson $ctx @{ stopping = $true; killed = $killed; message = 'Stop signal sent' }
            }
            elseif ($path -eq '/api/status') {
                $running = [bool]($proc -and -not $proc.HasExited)
                $tail = ''
                if (Test-Path $log) {
                    try {
                        $tail = (Get-Content $log -Tail 8 -Encoding UTF8 -ErrorAction Stop) -join "`n"
                    } catch {}
                }
                $code = if ($proc -and $proc.HasExited) { $proc.ExitCode } else { $null }
                SendJson $ctx @{ running = $running; exitCode = $code; log = $tail }
            }
            elseif ($path -eq '/api/update-lifecycle' -and $method -eq 'POST') {
                if (-not $lcProc -or $lcProc.HasExited) {
                    Remove-Item $lcStopFlag -ErrorAction SilentlyContinue
                    $cmd = "& '$here\update-lifecycle.ps1' *>&1 | Out-File -Encoding utf8 '$lcLog'"
                    $lcProc = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd
                    SendJson $ctx @{ started = $true; message = 'Lifecycle update process started' }
                } else {
                    SendJson $ctx @{ started = $false; message = 'Lifecycle update process is already running' }
                }
            }
            elseif ($path -eq '/api/stop-lifecycle' -and $method -eq 'POST') {
                Set-Content -Path $lcStopFlag -Value 'stop' -Encoding UTF8 -Force
                $killed = $false
                if ($lcProc -and -not $lcProc.HasExited) {
                    Start-Sleep -Milliseconds 400
                    if (-not $lcProc.HasExited) {
                        try {
                            Stop-Process -Id $lcProc.Id -Force -ErrorAction SilentlyContinue
                            $killed = $true
                        } catch {}
                    }
                }
                Add-Content -Path $lcLog -Value "`n[INFO] Stopped by user request at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding UTF8 -ErrorAction SilentlyContinue
                SendJson $ctx @{ stopping = $true; killed = $killed; message = 'Stop signal sent' }
            }
            elseif ($path -eq '/api/status-lifecycle') {
                $running = [bool]($lcProc -and -not $lcProc.HasExited)
                $tail = ''
                if (Test-Path $lcLog) {
                    try {
                        $tail = (Get-Content $lcLog -Tail 8 -Encoding UTF8 -ErrorAction Stop) -join "`n"
                    } catch {}
                }
                $code = if ($lcProc -and $lcProc.HasExited) { $lcProc.ExitCode } else { $null }
                SendJson $ctx @{ running = $running; exitCode = $code; log = $tail }
            }
            elseif ($path -eq '/' -or $path -eq '/index.html') {
                $file = Join-Path $here 'index.html'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'text/html; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('<h1>index.html not found</h1>')) 'text/html; charset=utf-8' 404
                }
            }
            elseif ($path -eq '/lifecycle.html') {
                $file = Join-Path $here 'lifecycle.html'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'text/html; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('<h1>lifecycle.html not found</h1>')) 'text/html; charset=utf-8' 404
                }
            }
            elseif ($path -eq '/data.js') {
                $file = Join-Path $here 'data.js'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'application/javascript; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('window.CVE_DATA={};')) 'application/javascript; charset=utf-8'
                }
            }
            elseif ($path -eq '/lifecycle-data.js') {
                $file = Join-Path $here 'lifecycle-data.js'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'application/javascript; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('window.LIFECYCLE_DB={};')) 'application/javascript; charset=utf-8'
                }
            }
            else {
                $ctx.Response.StatusCode = 404
                $ctx.Response.Close()
            }
        } catch {
            try {
                $ctx.Response.StatusCode = 500
                $ctx.Response.Close()
            } catch {}
        }
    }
} finally {
    if ($listener.IsListening) { $listener.Stop() }
}
