# Local web server for Palo Alto Networks CVE Advisory Checker
# Default Port: 8765 (falls back to 8766/8767 if in use)
# Usage: powershell -ExecutionPolicy Bypass -File server.ps1 [-NoBrowser] [-Port 8765]

param(
    [int]$Port = 8765,
    [switch]$NoBrowser
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'update.log'
$stopFlag = Join-Path $here 'stop.flag'

# Clean previous flags
Remove-Item $stopFlag -ErrorAction SilentlyContinue

$listener = $null
$actualPort = $Port

# Try requested port, then fallback to next available port if in use
for ($p = $Port; $p -le ($Port + 5); $p++) {
    $testListener = New-Object System.Net.HttpListener
    $testListener.Prefixes.Add("http://localhost:$p/")
    try {
        $testListener.Start()
        $listener = $testListener
        $actualPort = $p
        break
    } catch {
        $testListener.Close()
        Write-Host "[INFO] Port $p is busy or already in use, trying next port..." -ForegroundColor DarkYellow
    }
}

if (-not $listener) {
    Write-Host "[ERROR] Could not bind to any port in range $Port - $($Port + 5)." -ForegroundColor Red
    exit 1
}

Write-Host "==========================================================" -ForegroundColor DarkYellow
Write-Host " Palo Alto Networks CVE Advisory Checker Server" -ForegroundColor Yellow
Write-Host " Running at: http://localhost:$actualPort/" -ForegroundColor Green
Write-Host " Press Ctrl+C in this console to stop the server." -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor DarkYellow

if (-not $NoBrowser) {
    try {
        Start-Process "http://localhost:$actualPort/"
    } catch {}
}

$proc = $null

function Send($ctx, [byte[]]$bytes, [string]$type, [int]$status = 200) {
    $ctx.Response.StatusCode = $status
    $ctx.Response.ContentType = $type
    $ctx.Response.Headers.Add('Cache-Control', 'no-store, no-cache, must-revalidate')
    $ctx.Response.Headers.Add('Access-Control-Allow-Origin', '*')
    $ctx.Response.Headers.Add('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
    $ctx.Response.Headers.Add('Access-Control-Allow-Headers', 'Content-Type')
    $ctx.Response.ContentLength64 = $bytes.Length
    try {
        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        $ctx.Response.Close()
    } catch {}
}

function SendJson($ctx, $obj, [int]$status = 200) {
    $json = $obj | ConvertTo-Json -Compress -Depth 4
    Send $ctx ([Text.Encoding]::UTF8.GetBytes($json)) 'application/json; charset=utf-8' $status
}

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $path = $ctx.Request.Url.AbsolutePath
        $method = $ctx.Request.HttpMethod

        try {
            # Handle CORS preflight
            if ($method -eq 'OPTIONS') {
                $ctx.Response.StatusCode = 204
                $ctx.Response.Headers.Add('Access-Control-Allow-Origin', '*')
                $ctx.Response.Headers.Add('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
                $ctx.Response.Headers.Add('Access-Control-Allow-Headers', 'Content-Type')
                $ctx.Response.Close()
                continue
            }

            # API: Start Update
            if ($path -eq '/api/update' -and $method -eq 'POST') {
                if (-not $proc -or $proc.HasExited) {
                    Remove-Item $stopFlag -ErrorAction SilentlyContinue
                    $cmd = "& '$here\update-data.ps1' *>&1 | Out-File -Encoding utf8 '$log'"
                    $proc = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd
                    SendJson $ctx @{ started = $true; message = 'Update process started in background' }
                } else {
                    SendJson $ctx @{ started = $false; message = 'Update process is already running' }
                }
            }
            # API: Stop Update
            elseif ($path -eq '/api/stop' -and $method -eq 'POST') {
                Set-Content -Path $stopFlag -Value 'stop' -Encoding UTF8 -Force
                $killed = $false
                if ($proc -and -not $proc.HasExited) {
                    Start-Sleep -Milliseconds 600
                    if (-not $proc.HasExited) {
                        try {
                            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                            $killed = $true
                        } catch {}
                    }
                }
                Add-Content -Path $log -Value "`n[INFO] Stopped by user request at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding UTF8 -ErrorAction SilentlyContinue
                SendJson $ctx @{ stopping = $true; killed = $killed; message = 'Stop signal received and executed' }
            }
            # API: Status
            elseif ($path -eq '/api/status') {
                $running = [bool]($proc -and -not $proc.HasExited)
                $tail = ''
                if (Test-Path $log) {
                    try {
                        $tail = (Get-Content $log -Tail 10 -Encoding UTF8 -ErrorAction Stop) -join "`n"
                    } catch {}
                }
                $code = if ($proc -and $proc.HasExited) { $proc.ExitCode } else { $null }
                SendJson $ctx @{ running = $running; exitCode = $code; log = $tail }
            }
            # Web: Index
            elseif ($path -eq '/' -or $path -eq '/index.html') {
                $file = Join-Path $here 'index.html'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'text/html; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('<h1>index.html not found</h1>')) 'text/html; charset=utf-8' 404
                }
            }
            # Web: Upgrade Guide Page
            elseif ($path -eq '/upgrade.html') {
                $file = Join-Path $here 'upgrade.html'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'text/html; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('<h1>upgrade.html not found</h1>')) 'text/html; charset=utf-8' 404
                }
            }
            # Web: Data.js
            elseif ($path -eq '/data.js') {
                $file = Join-Path $here 'data.js'
                if (Test-Path $file) {
                    Send $ctx ([IO.File]::ReadAllBytes($file)) 'application/javascript; charset=utf-8'
                } else {
                    Send $ctx ([Text.Encoding]::UTF8.GetBytes('window.CVE_DATA={panos:[],panorama:[],globalprotect:[],versions:{panos:[],panorama:[],globalprotect:[]},dates:{},updated:""};')) 'application/javascript; charset=utf-8'
                }
            }
            # Favicon
            elseif ($path -eq '/favicon.ico') {
                $ctx.Response.StatusCode = 204
                $ctx.Response.Close()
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
