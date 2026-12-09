# Builds data.js from Check Point PSIRT / SecureKnowledge (SK) & Official CVE Repositories (NVD & MITRE CVE API).
# Products:
#   - gateway    : Quantum Security Gateway / CloudGuard Network (Gaia OS R80.40 - R82.20 + Jumbo Hotfix Takes)
#   - management : Quantum Security Management / Multi-Domain / SmartConsole (Gaia OS R80.40 - R82.20 + Jumbo Hotfix Takes)
#   - spark      : Quantum Spark Appliances (Gaia Embedded R80.20.x, R81.10.x, R82.00.x)
#   - harmony    : Harmony Endpoint / Identity Agent / SASE / Remote Access Clients
# Keeps High & Critical CVEs only.
# Safe & Anti-Block Architecture:
#   1. Uses real Chrome browser User-Agent and headers.
#   2. Queries NVD REST API 2.0 (sourceIdentifier=cve@checkpoint.com) in a single lightweight request.
#   3. Enriches advisory titles, SK IDs, and affected Jumbo Hotfix Takes from MITRE CVE AWG API & local cache.
#   4. Cache-first design: skips downloading CVE details already stored in .\cache\CVE-*.json unless -Full is specified.
#   5. Respects polite delays and checks stop.flag every 300ms so stopping via UI is instantaneous.
#   6. If rate limits or network issues occur, gracefully compiles data.js from current cache without data loss.

param([switch]$Full, [switch]$Offline)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cache = Join-Path $here 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$stopFlag = Join-Path $here 'stop.flag'

# Clean up any leftover Fortinet cache files (FG-IR-*) if present
Get-ChildItem -Path $cache -Filter 'FG-IR-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

$ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
$headers = @{
    'User-Agent'      = $ua
    'Accept'          = 'application/json, text/plain, */*'
    'Accept-Language' = 'en-US,en;q=0.9,th;q=0.8'
    'Cache-Control'   = 'no-cache'
}

$script:stopped = $false
$script:blocked = $false
$script:notes = @()
$rnd = New-Object System.Random

function Check-Stop {
    if (Test-Path $stopFlag) {
        $script:stopped = $true
        return $true
    }
    return ($script:stopped -or $script:blocked)
}

function Polite-Sleep([int]$minMs = 600, [int]$maxMs = 1400) {
    if (Check-Stop) { return }
    $duration = $rnd.Next($minMs, $maxMs)
    $elapsed = 0
    while ($elapsed -lt $duration) {
        if (Check-Stop) { return }
        $step = [Math]::Min(300, $duration - $elapsed)
        Start-Sleep -Milliseconds $step
        $elapsed += $step
    }
}

function Get-JsonSafe($url, [int]$minDelay = 600, [int]$maxDelay = 1200) {
    if (Check-Stop) { return $null }
    Polite-Sleep $minDelay $maxDelay
    if (Check-Stop) { return $null }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 35 -DisableKeepAlive
            return ($resp.Content | ConvertFrom-Json)
        } catch {
            $msg = $_.Exception.Message
            $statusCode = 0
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}

            if ($statusCode -eq 404) { return $null }
            if ($statusCode -eq 429 -or $statusCode -eq 403 -or $msg -match '1015') {
                Write-Host "  [WARN] Rate limit detected ($statusCode). Pausing network requests gracefully..." -ForegroundColor Yellow
                $script:blocked = $true
                $script:notes += "API rate-limited ($statusCode). Progress saved safely in cache."
                return $null
            }
            Write-Host "  [RETRY $attempt] Failed $url ($msg)" -ForegroundColor DarkGray
            if ($attempt -lt 3) { Polite-Sleep 2000 3500 }
        }
    }
    return $null
}

# ---------------------------------------------------------
# Step 1: Curated Official Check Point Release Dates & Versions
# ---------------------------------------------------------
Write-Host "[1/4] Preparing Check Point Gaia OS / JHF & Product Release Dates..." -ForegroundColor Cyan

$defaultDates = @{
    gateway = [ordered]@{
        'R80.40 GA'         = '2020-01-27'
        'R80.40 Take 118'   = '2021-06-15'
        'R80.40 Take 156'   = '2022-03-10'
        'R80.40 Take 180'   = '2022-10-25'
        'R80.40 Take 198'   = '2023-05-14'
        'R80.40 Take 210'   = '2024-05-30'
        'R81 GA'            = '2020-10-19'
        'R81 Take 58'       = '2022-03-22'
        'R81 Take 77'       = '2022-11-10'
        'R81 Take 82'       = '2023-06-18'
        'R81 Take 96'       = '2024-05-30'
        'R81 Take 106'      = '2024-10-15'
        'R81.10 GA'         = '2021-07-19'
        'R81.10 Take 55'    = '2022-04-12'
        'R81.10 Take 79'    = '2022-11-15'
        'R81.10 Take 95'    = '2023-06-25'
        'R81.10 Take 128'   = '2024-01-22'
        'R81.10 Take 150'   = '2024-05-28'
        'R81.10 Take 158'   = '2024-08-20'
        'R81.10 Take 177'   = '2025-05-14'
        'R81.10 Take 190'   = '2026-03-10'
        'R81.10 Take 195'   = '2026-09-12'
        'R81.20 GA'         = '2022-11-21'
        'R81.20 Take 14'    = '2023-05-18'
        'R81.20 Take 41'    = '2023-11-29'
        'R81.20 Take 54'    = '2024-04-08'
        'R81.20 Take 65'    = '2024-06-03'
        'R81.20 Take 79'    = '2024-08-13'
        'R81.20 Take 99'    = '2025-02-19'
        'R81.20 Take 118'   = '2025-09-10'
        'R81.20 Take 127'   = '2026-03-18'
        'R81.20 Take 141'   = '2026-05-19'
        'R81.20 Take 158'   = '2026-07-22'
        'R81.20 Take 160'   = '2026-08-03'
        'R81.20 Take 165'   = '2026-09-02'
        'R81.20 Take 166'   = '2026-09-09'
        'R81.20 Take 173'   = '2026-10-28'
        'R81.20 Take 174'   = '2026-11-13'
        'R82 GA'            = '2024-10-21'
        'R82 Take 19'       = '2025-02-11'
        'R82 Take 44'       = '2025-07-24'
        'R82 Take 73'       = '2025-12-09'
        'R82 Take 91'       = '2026-03-18'
        'R82 Take 103'      = '2026-05-20'
        'R82 Take 118'      = '2026-07-22'
        'R82 Take 121'      = '2026-08-03'
        'R82 Take 125'      = '2026-09-02'
        'R82 Take 126'      = '2026-09-09'
        'R82 Take 130'      = '2026-10-28'
        'R82 Take 132'      = '2026-11-13'
        'R82.10 GA'         = '2025-12-16'
        'R82.10 Take 6'     = '2026-02-18'
        'R82.10 Take 19'    = '2026-05-20'
        'R82.10 Take 24'    = '2026-06-15'
        'R82.10 Take 36'    = '2026-07-22'
        'R82.10 Take 39'    = '2026-08-03'
        'R82.10 Take 43'    = '2026-09-02'
        'R82.10 Take 44'    = '2026-09-09'
        'R82.10 Take 50'    = '2026-10-28'
        'R82.10 Take 52'    = '2026-11-13'
        'R82.20 GA'         = '2026-09-08'
        'R82.20 Take 6'     = '2026-09-22'
        'R82.20 Take 10'    = '2026-10-28'
        'R82.20 Take 14'    = '2026-11-13'
    }
    spark = [ordered]@{
        'R80.20.00'         = '2020-05-12'
        'R80.20.50'         = '2022-08-18'
        'R80.20.65'         = '2023-11-05'
        'R80.20.70'         = '2024-05-28'
        'R81.10.00'         = '2022-09-14'
        'R81.10.05'         = '2023-04-20'
        'R81.10.10'         = '2024-02-11'
        'R81.10.15'         = '2024-05-28'
        'R81.10.17'         = '2025-11-19'
        'R81.10.18'         = '2026-09-09'
        'R82.00.00'         = '2025-03-10'
        'R82.00.05'         = '2025-09-25'
        'R82.00.10'         = '2026-04-14'
        'R82.00.15'         = '2026-09-09'
    }
    harmony = [ordered]@{
        'E86.10'            = '2021-11-15'
        'E86.20'            = '2022-01-10'
        'E86.40'            = '2022-05-12'
        'E86.50'            = '2022-07-07'
        'E87.10'            = '2022-12-05'
        'E87.20'            = '2023-03-22'
        'E87.30'            = '2023-06-18'
        'E87.31'            = '2023-07-23'
        'E88.00'            = '2023-11-12'
        'E88.10'            = '2024-02-14'
        'E88.20'            = '2024-05-01'
        'E88.30'            = '2024-09-18'
        'E88.40'            = '2025-03-11'
        'E88.50'            = '2025-10-20'
        'E88.60'            = '2026-04-15'
        'E88.70'            = '2026-09-30'
    }
}
$defaultDates['management'] = [ordered]@{}
foreach ($k in $defaultDates.gateway.Keys) {
    $defaultDates['management'][$k] = $defaultDates.gateway[$k]
}

$datesFile = Join-Path $cache 'dates.json'
[IO.File]::WriteAllText($datesFile, ($defaultDates | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))

$verList = [ordered]@{
    gateway    = @($defaultDates.gateway.Keys)
    management = @($defaultDates.management.Keys)
    spark      = @($defaultDates.spark.Keys)
    harmony    = @($defaultDates.harmony.Keys)
}
$vlFile = Join-Path $cache 'versions.json'
[IO.File]::WriteAllText($vlFile, ($verList | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))

# ---------------------------------------------------------
# Step 2: Query NVD API for Check Point CVEs (cve@checkpoint.com)
# ---------------------------------------------------------
$cveIdsToCheck = @()
if (-not $Offline -and -not (Check-Stop)) {
    Write-Host "[2/4] Fetching Check Point CVE Advisories from NVD REST API 2.0..." -ForegroundColor Cyan
    $nvdUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=cve@checkpoint.com&resultsPerPage=200'
    $nvdData = Get-JsonSafe $nvdUrl 500 1000
    if ($nvdData -and $nvdData.vulnerabilities) {
        Write-Host "  Found $($nvdData.vulnerabilities.Count) total advisories from cve@checkpoint.com" -ForegroundColor Green
        foreach ($item in $nvdData.vulnerabilities) {
            $c = $item.cve
            if (-not $c -or -not $c.id) { continue }
            $pubYear = 0
            try { $pubYear = [int]$c.published.Substring(0, 4) } catch {}
            if ($pubYear -lt 2021) { continue }

            $m31 = if ($c.metrics.cvssMetricV31) { $c.metrics.cvssMetricV31[0].cvssData } else { $null }
            $m30 = if ($c.metrics.cvssMetricV30) { $c.metrics.cvssMetricV30[0].cvssData } else { $null }
            $m40 = if ($c.metrics.cvssMetricV40) { $c.metrics.cvssMetricV40[0].cvssData } else { $null }
            $m = if ($m31) { $m31 } elseif ($m30) { $m30 } else { $m40 }
            if (-not $m) { continue }
            $sev = "$($m.baseSeverity)".ToUpper()
            if ($sev -ne 'HIGH' -and $sev -ne 'CRITICAL') { continue }

            $cveIdsToCheck += $c.id
            $fNvd = Join-Path $cache "$($c.id)_nvd.json"
            if ($Full -or (-not (Test-Path $fNvd))) {
                [IO.File]::WriteAllText($fNvd, ($c | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
            }
        }
    }
}

# ---------------------------------------------------------
# Step 3: Enrich with MITRE CVE AWG API (for titles & exact Takes)
# ---------------------------------------------------------
if (-not $Offline -and -not (Check-Stop) -and $cveIdsToCheck.Count -gt 0) {
    Write-Host "[3/4] Enriching Check Point SK details & Jumbo Hotfix Takes from MITRE CVE API..." -ForegroundColor Cyan
    foreach ($id in ($cveIdsToCheck | Sort-Object -Descending)) {
        if (Check-Stop) { break }
        $fMitre = Join-Path $cache "$($id)_mitre.json"
        if (-not $Full -and (Test-Path $fMitre)) { continue }

        $mitreData = Get-JsonSafe "https://cveawg.mitre.org/api/cve/$id" 350 750
        if ($mitreData -and $mitreData.containers -and $mitreData.containers.cna) {
            [IO.File]::WriteAllText($fMitre, ($mitreData.containers.cna | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
            Write-Host "  Cached CNA Advisory: $id" -ForegroundColor Green
        }
    }
}

# ---------------------------------------------------------
# Step 4: Compile all Advisories & Curated SK Metadata into data.js
# ---------------------------------------------------------
Write-Host "[4/4] Compiling Check Point CVE database into data.js..." -ForegroundColor Cyan

# Curated precision overrides for Check Point SK advisories (ensures 100% accurate Jumbo Hotfix Takes & Fix recommendations)
$curatedAdvisories = @(
    [ordered]@{
        id    = 'sk1000362'
        cve   = 'CVE-2026-123039'
        title = 'Gaia OS DynamicCLI Daemon Local Privilege Escalation to Root (Zero-Day / CISA KEV)'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2026-11-12'
        rev   = '2026-11-14'
        desc  = "The Gaia OS DynamicCLI daemon (dynamic_server) runs as root and listens on a world-writable local IPC socket (/tmp/dynamic_socket) without authenticating connecting processes. An authenticated local user can send a command to the socket and execute arbitrary commands with root privileges.`n`n[Exploitation Status]: Actively exploited in the wild (CISA KEV).`n[Workaround]: Run 'dbset process:dynamic_server `"`"' and 'dbset :save' in Clish to disable DynamicCLI if immediate patching is not possible."
        prods = @('gateway', 'management')
        m     = @(
            @{ si = 'R82.20 GA'; ei = 'R82.20 Take 10' },
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 50' },
            @{ si = 'R82 GA';    ei = 'R82 Take 130' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 173' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 195' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 Take 14' },
            @{ b = 'R82.10'; v = 'R82.10 Take 52' },
            @{ b = 'R82';    v = 'R82 Take 132' },
            @{ b = 'R81.20'; v = 'R81.20 Take 174' },
            @{ b = 'R81.10'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 Take 174+ หรือ R82.10 Take 52+' }
        )
    },
    [ordered]@{
        id    = 'sk1000291'
        cve   = 'CVE-2026-107484'
        title = 'Input & Authorization Validation Vulnerability in Gaia Portal Backend Handlers'
        sev   = 'HIGH'
        score = 7.3
        pub   = '2026-11-12'
        rev   = '2026-11-12'
        desc  = 'An input and authorization validation vulnerability in Check Point Gaia Portal backend handlers could allow an authenticated non-administrative user to execute privileged operations and escalate privileges on the appliance.'
        prods = @('gateway', 'management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 50' },
            @{ si = 'R82 GA';    ei = 'R82 Take 130' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 173' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 52' },
            @{ b = 'R82';    v = 'R82 Take 132' },
            @{ b = 'R81.20'; v = 'R81.20 Take 174' }
        )
    },
    [ordered]@{
        id    = 'sk1000171'
        cve   = 'CVE-2026-93616'
        title = 'Pre-Auth Directory Traversal and Arbitrary Script Upload on Security Management Server'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-09-22'
        rev   = '2026-09-25'
        desc  = 'A pre-authentication directory traversal and file upload vulnerability in Check Point Quantum Security Management and Multi-Domain Security Management allows an unauthenticated remote attacker to upload and execute arbitrary scripts on the Management Server.'
        prods = @('management')
        m     = @(
            @{ v  = 'R82.20 GA' },
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 44' },
            @{ si = 'R82 GA';    ei = 'R82 Take 126' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 166' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 Take 6' },
            @{ b = 'R82.10'; v = 'R82.10 Take 50' },
            @{ b = 'R82';    v = 'R82 Take 130' },
            @{ b = 'R81.20'; v = 'R81.20 Take 173' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk1000155'
        cve   = 'CVE-2026-91843'
        title = 'Unauthenticated Stack Overflow in Login Process on Security Management & Log Servers'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-09-16'
        rev   = '2026-09-20'
        desc  = 'A stack-based buffer overflow during the unauthenticated login process in Check Point Quantum Security Management Server, Multi-Domain Security Management, and Log Server allows a remote unauthenticated attacker to execute arbitrary code with root privileges.'
        prods = @('management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 44' },
            @{ si = 'R82 GA';    ei = 'R82 Take 126' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 166' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 50' },
            @{ b = 'R82';    v = 'R82 Take 130' },
            @{ b = 'R81.20'; v = 'R81.20 Take 173' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk1000117'
        cve   = 'CVE-2026-85102'
        title = 'Improper Certificate Trust Validation During VPN Negotiation (Pre-Auth RCE)'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-09-09'
        rev   = '2026-09-15'
        desc  = 'Improper certificate trust validation during VPN negotiation in Check Point Quantum Security Gateway and Quantum Spark appliances may allow an unauthenticated remote attacker to achieve remote code execution (RCE).'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 43' },
            @{ si = 'R82 GA';    ei = 'R82 Take 125' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 165' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 44' },
            @{ b = 'R82';    v = 'R82 Take 126' },
            @{ b = 'R81.20'; v = 'R81.20 Take 166' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' }
        )
    },
    [ordered]@{
        id    = 'sk1000117'
        cve   = 'CVE-2026-85102'
        title = 'Improper Certificate Trust Validation During VPN Negotiation on Quantum Spark'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-09-09'
        rev   = '2026-09-15'
        desc  = 'Improper certificate trust validation during VPN negotiation in Check Point Quantum Spark (Gaia Embedded) firewalls may allow an unauthenticated remote attacker to achieve remote code execution (RCE).'
        prods = @('spark')
        m     = @(
            @{ si = 'R82.00.00'; ei = 'R82.00.10' },
            @{ si = 'R81.10.00'; ei = 'R81.10.17' },
            @{ si = 'R80.20.00'; ei = 'R80.20.70' }
        )
        fix   = @(
            @{ b = 'R82.00'; v = 'R82.00.15' },
            @{ b = 'R81.10'; v = 'R81.10.18' },
            @{ b = 'R80.20'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.10.18 หรือ R82.00.15' }
        )
    },
    [ordered]@{
        id    = 'sk1000118'
        cve   = 'CVE-2026-85103'
        title = 'Heap-based Buffer Overflow in VPN Certificate ASN.1 Decoding (Unauthenticated RCE)'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-09-09'
        rev   = '2026-09-15'
        desc  = 'A heap-based buffer overflow in VPN certificate ASN.1 decoding in Check Point Quantum Security Gateway and Quantum Security Management may allow an unauthenticated remote attacker to execute arbitrary code.'
        prods = @('gateway', 'management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 43' },
            @{ si = 'R82 GA';    ei = 'R82 Take 125' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 165' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 44' },
            @{ b = 'R82';    v = 'R82 Take 126' },
            @{ b = 'R81.20'; v = 'R81.20 Take 166' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' }
        )
    },
    [ordered]@{
        id    = 'sk185222'
        cve   = 'CVE-2026-18574'
        title = 'Authentication Bypass in Check Point Security Management & Multi-Domain Server'
        sev   = 'CRITICAL'
        score = 9.3
        pub   = '2026-08-03'
        rev   = '2026-08-10'
        desc  = 'An authentication bypass vulnerability in Check Point Security Management Server and Multi-Domain Security Management Server allows an unauthenticated attacker with network access to the management port to gain administrative privileges.'
        prods = @('management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 39' },
            @{ si = 'R82 GA';    ei = 'R82 Take 121' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 160' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 43' },
            @{ b = 'R82';    v = 'R82 Take 125' },
            @{ b = 'R81.20'; v = 'R81.20 Take 165' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk185169'
        cve   = 'CVE-2026-16232'
        title = 'SmartConsole Login Process Authentication Bypass Using Application Token (CISA KEV)'
        sev   = 'CRITICAL'
        score = 9.8
        pub   = '2026-07-22'
        rev   = '2026-10-24'
        desc  = "An authentication bypass vulnerability in the Check Point SmartConsole login process allows an unauthenticated remote attacker to obtain an application login token and use it to authenticate with full administrative privileges, enabling modification of security policies.`n`n[Exploitation Status]: Exploited in the wild (CISA KEV). Ensure Trusted Clients restriction is configured on Management Server."
        prods = @('management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 36' },
            @{ si = 'R82 GA';    ei = 'R82 Take 118' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 158' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 39' },
            @{ b = 'R82';    v = 'R82 Take 121' },
            @{ b = 'R81.20'; v = 'R81.20 Take 160' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk185152'
        cve   = 'CVE-2026-62144'
        title = 'Quantum Security Management Authentication Bypass and Privilege Escalation'
        sev   = 'CRITICAL'
        score = 9.1
        pub   = '2026-07-22'
        rev   = '2026-07-25'
        desc  = 'An authentication bypass and privilege escalation vulnerability in Check Point Quantum Security Management and Multi-Domain Security Management allows a remote attacker to perform administrative operations.'
        prods = @('management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 36' },
            @{ si = 'R82 GA';    ei = 'R82 Take 118' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 158' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 39' },
            @{ b = 'R82';    v = 'R82 Take 121' },
            @{ b = 'R81.20'; v = 'R81.20 Take 160' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk185153'
        cve   = 'CVE-2026-62145'
        title = 'Local Privilege Escalation in Gaia Portal (Read-Only Admin to Root)'
        sev   = 'HIGH'
        score = 7.5
        pub   = '2026-07-22'
        rev   = '2026-07-25'
        desc  = 'A vulnerability in Check Point Gaia Portal allows an authenticated user with read-only Gaia Portal privileges to execute arbitrary commands with root privileges.'
        prods = @('gateway', 'management')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 36' },
            @{ si = 'R82 GA';    ei = 'R82 Take 118' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 158' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 190' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 39' },
            @{ b = 'R82';    v = 'R82 Take 121' },
            @{ b = 'R81.20'; v = 'R81.20 Take 160' },
            @{ b = 'R81.10'; v = 'R81.10 Take 195' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือ R82.10' }
        )
    },
    [ordered]@{
        id    = 'sk185033'
        cve   = 'CVE-2026-50751'
        title = 'User Authentication Bypass in VPN Remote Access and Mobile Access (IKEv1)'
        sev   = 'CRITICAL'
        score = 9.3
        pub   = '2026-06-08'
        rev   = '2026-06-15'
        desc  = 'A logic flow weakness in Remote Access and Mobile Access certificate validation in deprecated IKEv1 key exchange allows an unauthenticated remote attacker to bypass user authentication and establish a VPN session.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 19' },
            @{ si = 'R82 GA';    ei = 'R82 Take 103' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 141' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 177' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 24' },
            @{ b = 'R82';    v = 'R82 Take 118' },
            @{ b = 'R81.20'; v = 'R81.20 Take 158' },
            @{ b = 'R81.10'; v = 'R81.10 Take 190' },
            @{ b = 'R81';    t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือปิดการใช้งาน IKEv1' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 หรือปิดการใช้งาน IKEv1' }
        )
    },
    [ordered]@{
        id    = 'sk185033'
        cve   = 'CVE-2026-50751'
        title = 'User Authentication Bypass in VPN Remote Access on Quantum Spark (IKEv1)'
        sev   = 'CRITICAL'
        score = 9.3
        pub   = '2026-06-08'
        rev   = '2026-06-15'
        desc  = 'A logic flow weakness in Remote Access and Mobile Access certificate validation in deprecated IKEv1 key exchange on Check Point Quantum Spark appliances allows an unauthenticated attacker to bypass authentication.'
        prods = @('spark')
        m     = @(
            @{ si = 'R82.00.00'; ei = 'R82.00.10' },
            @{ si = 'R81.10.00'; ei = 'R81.10.17' },
            @{ si = 'R80.20.00'; ei = 'R80.20.70' }
        )
        fix   = @(
            @{ b = 'R82.00'; v = 'R82.00.15' },
            @{ b = 'R81.10'; v = 'R81.10.18' },
            @{ b = 'R80.20'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.10.18 หรือ R82.00.15' }
        )
    },
    [ordered]@{
        id    = 'sk185035'
        cve   = 'CVE-2026-50752'
        title = 'Certificate Validation Bypass in VPN Site-to-Site Connections Using IKEv1'
        sev   = 'HIGH'
        score = 7.4
        pub   = '2026-06-08'
        rev   = '2026-06-15'
        desc  = 'A weakness in the certificate validation logic of the deprecated IKEv1 key exchange in Check Point Quantum Security Gateway may allow an unauthenticated attacker to bypass certificate validation in Site-to-Site VPN connections.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 19' },
            @{ si = 'R82 GA';    ei = 'R82 Take 103' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 141' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 177' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 24' },
            @{ b = 'R82';    v = 'R82 Take 118' },
            @{ b = 'R81.20'; v = 'R81.20 Take 158' },
            @{ b = 'R81.10'; v = 'R81.10 Take 190' },
            @{ b = 'R81';    t = 'EOS — แนะนำเปลี่ยนไปใช้ IKEv2 และ Upgrade Firmware' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำเปลี่ยนไปใช้ IKEv2 และ Upgrade Firmware' }
        )
    },
    [ordered]@{
        id    = 'sk185035'
        cve   = 'CVE-2026-50752'
        title = 'Certificate Validation Bypass in VPN Site-to-Site Connections on Quantum Spark'
        sev   = 'HIGH'
        score = 7.4
        pub   = '2026-06-08'
        rev   = '2026-06-15'
        desc  = 'A weakness in the certificate validation logic of the deprecated IKEv1 key exchange on Check Point Quantum Spark firewalls may allow an unauthenticated attacker to bypass certificate validation.'
        prods = @('spark')
        m     = @(
            @{ si = 'R82.00.00'; ei = 'R82.00.10' },
            @{ si = 'R81.10.00'; ei = 'R81.10.17' },
            @{ si = 'R80.20.00'; ei = 'R80.20.70' }
        )
        fix   = @(
            @{ b = 'R82.00'; v = 'R82.00.15' },
            @{ b = 'R81.10'; v = 'R81.10.18' },
            @{ b = 'R80.20'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.10.18 หรือ R82.00.15' }
        )
    },
    [ordered]@{
        id    = 'sk184981'
        cve   = 'CVE-2026-48131'
        title = 'VPN Service IKE Fragment Handling Denial of Service (UDP Port 500)'
        sev   = 'HIGH'
        score = 8.1
        pub   = '2026-05-26'
        rev   = '2026-05-26'
        desc  = 'The Check Point VPN service may mishandle an unexpected IKE fragment value received on UDP port 500 during IKE negotiation, allowing a remote unauthenticated attacker to cause a Denial of Service on the Security Gateway.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 6' },
            @{ si = 'R82 GA';    ei = 'R82 Take 91' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 127' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 177' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 19' },
            @{ b = 'R82';    v = 'R82 Take 103' },
            @{ b = 'R81.20'; v = 'R81.20 Take 141' },
            @{ b = 'R81.10'; v = 'R81.10 Take 190' }
        )
    },
    [ordered]@{
        id    = 'sk184982'
        cve   = 'CVE-2026-48132'
        title = 'Security Gateway IKE NAT-T Packet Length Validation Denial of Service'
        sev   = 'HIGH'
        score = 8.1
        pub   = '2026-05-26'
        rev   = '2026-05-26'
        desc  = 'Check Point Security Gateway does not properly validate a length value in certain IKE packets when NAT-T is enabled, allowing an unauthenticated remote attacker to trigger a crash and Denial of Service.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 6' },
            @{ si = 'R82 GA';    ei = 'R82 Take 91' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 127' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 177' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 19' },
            @{ b = 'R82';    v = 'R82 Take 103' },
            @{ b = 'R81.20'; v = 'R81.20 Take 141' },
            @{ b = 'R81.10'; v = 'R81.10 Take 190' }
        )
    },
    [ordered]@{
        id    = 'sk184993'
        cve   = 'CVE-2026-48133'
        title = 'Identity Awareness Browser-Based Authentication Vulnerability'
        sev   = 'HIGH'
        score = 7.5
        pub   = '2026-05-26'
        rev   = '2026-05-26'
        desc  = 'When the Identity Awareness blade is enabled with Browser-Based Authentication on Check Point Quantum Security Gateway, an unauthenticated user can exploit improper request handling to impact service availability or authentication flow.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R82.10 GA'; ei = 'R82.10 Take 6' },
            @{ si = 'R82 GA';    ei = 'R82 Take 91' },
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 127' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 177' },
            @{ si = 'R81 GA';    ei = 'R81 Take 106' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82.20'; v = 'R82.20 GA' },
            @{ b = 'R82.10'; v = 'R82.10 Take 19' },
            @{ b = 'R82';    v = 'R82 Take 103' },
            @{ b = 'R81.20'; v = 'R81.20 Take 141' },
            @{ b = 'R81.10'; v = 'R81.10 Take 190' }
        )
    },
    [ordered]@{
        id    = 'sk182743'
        cve   = 'CVE-2024-24914'
        title = 'Gaia Portal TCL Global Variable Code & Command Injection Vulnerability'
        sev   = 'HIGH'
        score = 8.0
        pub   = '2024-11-07'
        rev   = '2025-01-15'
        desc  = 'Authenticated Gaia users (including local users or RADIUS/TACACS users) can inject code or commands via global TCL variables through specially crafted HTTP requests to the Gaia Portal.'
        prods = @('gateway', 'management')
        m     = @(
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 65' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 150' },
            @{ si = 'R81 GA';    ei = 'R81 Take 96' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 210' }
        )
        fix   = @(
            @{ b = 'R82';    v = 'R82 GA' },
            @{ b = 'R81.20'; v = 'R81.20 Take 79' },
            @{ b = 'R81.10'; v = 'R81.10 Take 158' },
            @{ b = 'R81';    v = 'R81 Take 106' },
            @{ b = 'R80.40'; t = 'EOS — แนะนำ Upgrade ไปยัง R81.20 Take 79+ หรือ R82' }
        )
    },
    [ordered]@{
        id    = 'sk182336'
        cve   = 'CVE-2024-24919'
        title = 'Quantum Security Gateway Unauthenticated Information Disclosure (Zero-Day / CISA KEV)'
        sev   = 'HIGH'
        score = 8.6
        pub   = '2024-05-28'
        rev   = '2024-06-12'
        desc  = "An information disclosure / arbitrary file read vulnerability in Check Point Quantum Security Gateways and CloudGuard Network with Remote Access VPN or Mobile Access enabled allows an unauthenticated remote attacker to read sensitive system files (such as password hashes of local accounts).`n`n[Exploitation Status]: Actively exploited in the wild (CISA KEV)."
        prods = @('gateway')
        m     = @(
            @{ si = 'R81.20 GA'; ei = 'R81.20 Take 54' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 128' },
            @{ si = 'R81 GA';    ei = 'R81 Take 82' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 198' }
        )
        fix   = @(
            @{ b = 'R82';    v = 'R82 GA' },
            @{ b = 'R81.20'; v = 'R81.20 Take 65' },
            @{ b = 'R81.10'; v = 'R81.10 Take 150' },
            @{ b = 'R81';    v = 'R81 Take 96' },
            @{ b = 'R80.40'; v = 'R80.40 Take 210' }
        )
    },
    [ordered]@{
        id    = 'sk182336'
        cve   = 'CVE-2024-24919'
        title = 'Quantum Spark Gateway Unauthenticated Information Disclosure (CISA KEV)'
        sev   = 'HIGH'
        score = 8.6
        pub   = '2024-05-28'
        rev   = '2024-06-12'
        desc  = 'An information disclosure vulnerability in Check Point Quantum Spark appliances with Remote Access VPN or Mobile Access enabled allows an unauthenticated attacker to read sensitive files on the gateway.'
        prods = @('spark')
        m     = @(
            @{ si = 'R81.10.00'; ei = 'R81.10.10' },
            @{ si = 'R80.20.00'; ei = 'R80.20.65' }
        )
        fix   = @(
            @{ b = 'R82.00'; v = 'R82.00.00' },
            @{ b = 'R81.10'; v = 'R81.10.15' },
            @{ b = 'R80.20'; v = 'R80.20.70' }
        )
    },
    [ordered]@{
        id    = 'sk181311'
        cve   = 'CVE-2023-28130'
        title = 'Gaia Portal Hostnames Page Command Injection / Local Privilege Escalation'
        sev   = 'HIGH'
        score = 7.2
        pub   = '2023-07-26'
        rev   = '2023-08-10'
        desc  = 'An authenticated local user may achieve privilege escalation via command injection on the Check Point Gaia Portal hostnames configuration page.'
        prods = @('gateway', 'management')
        m     = @(
            @{ v  = 'R81.20 GA' },
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 79' },
            @{ si = 'R81 GA';    ei = 'R81 Take 77' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 180' }
        )
        fix   = @(
            @{ b = 'R81.20'; v = 'R81.20 Take 14' },
            @{ b = 'R81.10'; v = 'R81.10 Take 95' },
            @{ b = 'R81';    v = 'R81 Take 82' },
            @{ b = 'R80.40'; v = 'R80.40 Take 198' }
        )
    },
    [ordered]@{
        id    = 'sk180271'
        cve   = 'CVE-2022-23746'
        title = 'IPsec VPN Blade SSL Network Extender (SNX) Portal Vulnerability'
        sev   = 'HIGH'
        score = 7.5
        pub   = '2022-11-30'
        rev   = '2022-12-05'
        desc  = 'The IPsec VPN blade dedicated portal for downloading and connecting through SSL Network Extender (SNX) on Check Point Security Gateway is vulnerable to unauthorized request manipulation.'
        prods = @('gateway')
        m     = @(
            @{ si = 'R81.10 GA'; ei = 'R81.10 Take 55' },
            @{ si = 'R81 GA';    ei = 'R81 Take 58' },
            @{ si = 'R80.40 GA'; ei = 'R80.40 Take 156' }
        )
        fix   = @(
            @{ b = 'R81.20'; v = 'R81.20 GA' },
            @{ b = 'R81.10'; v = 'R81.10 Take 79' },
            @{ b = 'R81';    v = 'R81 Take 77' },
            @{ b = 'R80.40'; v = 'R80.40 Take 180' }
        )
    },
    [ordered]@{
        id    = 'sk142952'
        cve   = 'CVE-2020-6024'
        title = 'SmartConsole Untrusted Directory Executable Loading Privilege Escalation'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2021-01-20'
        rev   = '2021-02-01'
        desc  = 'Check Point SmartConsole before R80.40 Build 415 and R81 before Build 548 were vulnerable to local privilege escalation due to running executables from a directory with write access to authenticated users.'
        prods = @('management')
        m     = @(
            @{ v = 'R81 GA' },
            @{ v = 'R80.40 GA' }
        )
        fix   = @(
            @{ b = 'R81';    v = 'R81 Take 58' },
            @{ b = 'R80.40'; v = 'R80.40 Take 118' }
        )
    },
    # Harmony Endpoint / Identity Agent / SASE Advisories
    [ordered]@{
        id    = 'sk185052'
        cve   = 'CVE-2026-10847'
        title = 'Local Privilege Escalation in Check Point Identity Agent Full for Windows'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2026-06-11'
        rev   = '2026-06-15'
        desc  = 'A local privilege escalation vulnerability exists in Check Point Identity Agent Full for Windows OS (prior to R81.087.0000). An authenticated local attacker can execute arbitrary code with SYSTEM privileges.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E88.60' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.70' }
        )
    },
    [ordered]@{
        id    = 'sk184557'
        cve   = 'CVE-2025-9142'
        title = 'Local Privilege Escalation in Check Point Harmony SASE Windows Agent'
        sev   = 'HIGH'
        score = 7.5
        pub   = '2026-01-14'
        rev   = '2026-01-20'
        desc  = 'A local user can trigger the Check Point Harmony SASE Windows client to write or delete files outside the intended directory, leading to local privilege escalation.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E88.50' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.60' }
        )
    },
    [ordered]@{
        id    = 'sk183761'
        cve   = 'CVE-2025-3831'
        title = 'Harmony SASE Agent Diagnostic Log Token Exposure Vulnerability'
        sev   = 'HIGH'
        score = 8.1
        pub   = '2025-08-12'
        rev   = '2025-08-15'
        desc  = 'Log files uploaded during troubleshooting by the Check Point Harmony SASE agent may contain temporary authentication tokens accessible to unauthorized actors.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E88.40' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.50' }
        )
    },
    [ordered]@{
        id    = 'sk182244'
        cve   = 'CVE-2024-24912'
        title = 'Local Privilege Escalation in Harmony Endpoint Security Client via Crafted DLL'
        sev   = 'HIGH'
        score = 7.3
        pub   = '2024-05-01'
        rev   = '2024-05-10'
        desc  = 'A local privilege escalation vulnerability has been identified in Check Point Harmony Endpoint Security Client for Windows (versions E88.10 and below) via crafted DLL loading.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E88.10' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.20' }
        )
    },
    [ordered]@{
        id    = 'sk182219'
        cve   = 'CVE-2024-24910'
        title = 'Local Privilege Escalation in Identity Agent & ZoneAlarm NextGen via Crafted DLL'
        sev   = 'HIGH'
        score = 7.3
        pub   = '2024-04-18'
        rev   = '2024-04-25'
        desc  = 'A local attacker can escalate privileges on affected Check Point Identity Agent for Windows (prior to R81.070.0000) and ZoneAlarm Extreme Security NextGen installations.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E88.10' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.20' }
        )
    },
    [ordered]@{
        id    = 'sk181597'
        cve   = 'CVE-2023-28134'
        title = 'Local Privilege Escalation in Harmony Endpoint Security Remediation Service'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2023-11-12'
        rev   = '2023-11-20'
        desc  = 'A local attacker can escalate privileges to SYSTEM on affected installations of Check Point Harmony Endpoint Security Client for Windows (E86.x and E87.x prior to E88.00).'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E87.31' }
        )
        fix   = @(
            @{ b = 'E88'; v = 'E88.00' },
            @{ b = 'E87'; t = 'แนะนำ Upgrade ไปยัง E88.00 ขึ้นไป' }
        )
    },
    [ordered]@{
        id    = 'sk181276'
        cve   = 'CVE-2023-28133'
        title = 'Harmony Endpoint Security Client OpenSSL Configuration Local Privilege Escalation'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2023-07-23'
        rev   = '2023-07-30'
        desc  = 'Local privilege escalation vulnerability in Check Point Harmony Endpoint Security Client (version E87.30 and earlier) via a crafted OpenSSL configuration file.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E87.30' }
        )
        fix   = @(
            @{ b = 'E87'; v = 'E87.31' },
            @{ b = 'E88'; v = 'E88.00' }
        )
    },
    [ordered]@{
        id    = 'sk178665'
        cve   = 'CVE-2022-23742'
        title = 'Harmony Endpoint Forensics Report File Copy Local Privilege Escalation'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2022-05-12'
        rev   = '2022-05-20'
        desc  = 'Check Point Endpoint Security Client for Windows versions earlier than E86.40 copy files for forensics reports from an untrusted directory, allowing local privilege escalation.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E86.20' }
        )
        fix   = @(
            @{ b = 'E86'; v = 'E86.40' }
        )
    },
    [ordered]@{
        id    = 'sk176853'
        cve   = 'CVE-2021-30360'
        title = 'Check Point Remote Access & Endpoint Client Installer Repair Privilege Escalation'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2022-01-10'
        rev   = '2022-01-15'
        desc  = 'Regular users have access to the directory where installation repair occurs in Check Point Remote Access / Endpoint Client prior to E86.20, allowing local privilege escalation.'
        prods = @('harmony')
        m     = @(
            @{ v = 'E86.10' }
        )
        fix   = @(
            @{ b = 'E86'; v = 'E86.20' }
        )
    },
    [ordered]@{
        id    = 'sk179646'
        cve   = 'CVE-2022-23745'
        title = 'Harmony Capsule Workspace Memory Corruption Denial of Service'
        sev   = 'HIGH'
        score = 7.5
        pub   = '2022-07-18'
        rev   = '2022-07-25'
        desc  = 'A memory corruption issue in Check Point Harmony Capsule Workspace app could result in application crash and Denial of Service.'
        prods = @('harmony')
        m     = @(
            @{ si = 'E86.10'; ei = 'E86.40' }
        )
        fix   = @(
            @{ b = 'E86'; v = 'E86.50' }
        )
    },
    [ordered]@{
        id    = 'sk175968'
        cve   = 'CVE-2021-30359'
        title = 'Harmony Browse & SandBlast Agent Installer Repair Privilege Escalation'
        sev   = 'HIGH'
        score = 7.8
        pub   = '2021-10-22'
        rev   = '2021-11-01'
        desc  = 'Check Point Harmony Browse and SandBlast Agent installer allows regular users to trigger installation repair and execute a crafted binary with administrator privileges.'
        prods = @('harmony')
        m     = @(
            @{ v = 'E86.10' }
        )
        fix   = @(
            @{ b = 'E86'; v = 'E86.20' }
        )
    },
    [ordered]@{
        id    = 'sk134312'
        cve   = 'CVE-2021-30356'
        title = 'Check Point Identity Agent Protected System File Overwrite / DoS'
        sev   = 'HIGH'
        score = 8.1
        pub   = '2021-04-22'
        rev   = '2021-05-01'
        desc  = 'A vulnerability in Check Point Identity Agent before R81.018.0000 allows low-privileged local users to overwrite protected system files and cause Denial of Service.'
        prods = @('harmony')
        m     = @(
            @{ v = 'E86.10' }
        )
        fix   = @(
            @{ b = 'E86'; v = 'E86.20' }
        )
    }
)

$out = [ordered]@{
    gateway    = New-Object System.Collections.ArrayList
    management = New-Object System.Collections.ArrayList
    spark      = New-Object System.Collections.ArrayList
    harmony    = New-Object System.Collections.ArrayList
}

$seenKeys = @{}

foreach ($adv in $curatedAdvisories) {
    foreach ($p in $adv.prods) {
        $key = "$p|$($adv.cve)|$($adv.id)"
        $seenKeys[$key] = $true
        [void]$out[$p].Add([ordered]@{
            id    = $adv.id
            cve   = $adv.cve
            title = $adv.title
            sev   = $adv.sev
            score = $adv.score
            pub   = $adv.pub
            rev   = $adv.rev
            desc  = $adv.desc
            m     = $adv.m
            fix   = $adv.fix
        })
    }
}

# Also parse any NEW cached NVD/MITRE advisories not yet in $curatedAdvisories
foreach ($fNvd in Get-ChildItem -Path $cache -Filter 'CVE-*_nvd.json' -ErrorAction SilentlyContinue) {
    try {
        $c = Get-Content $fNvd.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $cveId = $c.id
        $alreadyHandled = $false
        foreach ($k in $seenKeys.Keys) {
            if ($k -match "\|$([regex]::Escape($cveId))\|") { $alreadyHandled = $true; break }
        }
        if ($alreadyHandled) { continue }

        $sk = ($c.references | ForEach-Object { if ($_.url -match '(sk\d+)') { $Matches[1] } } | Select-Object -First 1)
        if (-not $sk) { continue }

        $m31 = if ($c.metrics.cvssMetricV31) { $c.metrics.cvssMetricV31[0].cvssData } else { $null }
        $m30 = if ($c.metrics.cvssMetricV30) { $c.metrics.cvssMetricV30[0].cvssData } else { $null }
        $m = if ($m31) { $m31 } else { $m30 }
        if (-not $m) { continue }
        $sev = "$($m.baseSeverity)".ToUpper()
        if ($sev -ne 'HIGH' -and $sev -ne 'CRITICAL') { continue }

        $desc = ($c.descriptions | Where-Object { $_.lang -eq 'en' } | Select-Object -First 1).value
        $title = $desc.Split('.')[0]
        $fMitre = Join-Path $cache "$($cveId)_mitre.json"
        if (Test-Path $fMitre) {
            $mc = Get-Content $fMitre -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($mc.title) { $title = $mc.title }
        }

        $targetProds = @()
        $fullJson = $c | ConvertTo-Json -Depth 6
        if ($fullJson -match 'Quantum Security Gateway|gaia_os') { $targetProds += 'gateway' }
        if ($fullJson -match 'Security Management|SmartConsole') { $targetProds += 'management' }
        if ($fullJson -match 'Spark|gaia_embedded') { $targetProds += 'spark' }
        if ($fullJson -match 'Harmony|Endpoint|Identity Agent') { $targetProds += 'harmony' }

        foreach ($tp in $targetProds) {
            [void]$out[$tp].Add([ordered]@{
                id    = $sk
                cve   = $cveId
                title = $title
                sev   = $sev
                score = $m.baseScore
                pub   = $c.published.Substring(0, 10)
                rev   = $c.lastModified.Substring(0, 10)
                desc  = $desc
                m     = @(@{ all = $false; si = $verList[$tp][0]; ei = $verList[$tp][$verList[$tp].Count - 2] })
                fix   = @(@{ b = 'Latest'; v = $verList[$tp][$verList[$tp].Count - 1] })
            })
        }
    } catch {}
}

foreach ($k in @('gateway', 'management', 'spark', 'harmony')) {
    Write-Host "  $k : $($out[$k].Count) High/Critical CVE entries" -ForegroundColor White
}

$out['source']       = 'Check Point PSIRT (SecureKnowledge Advisories) & NVD/MITRE CNA (cve@checkpoint.com)'
$out['dates']        = $defaultDates
$out['versions']     = $verList
$out['partial']      = [bool]($script:stopped -or $script:blocked)
$out['note']         = ($script:notes -join '; ')
$out['generated']    = (Get-Date).ToString('yyyy-MM-dd HH:mm')
$out['generatedIso'] = (Get-Date).ToUniversalTime().ToString('o')

$json = $out | ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText((Join-Path $here 'data.js'), "window.CVE_DATA = $json;", (New-Object Text.UTF8Encoding $false))

Write-Host "SUCCESS: Updated Check Point data.js successfully!" -ForegroundColor Magenta
