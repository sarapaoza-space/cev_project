# Builds data.js from Fortinet PSIRT (FortiGuard) advisories and documentation.
# Products: FortiOS (FortiGate), FortiAnalyzer, FortiManager, FortiProxy. Keeps High/Critical only (7.0+ era).
# Designed to NEVER get blocked by fortiguard.com:
#   1. Uses real Chrome browser User-Agent and headers.
#   2. Checks Fortinet's public RSS feed on filestore.fortinet.com first (CDN static storage, zero blocking).
#   3. Downloads CSAF JSON files directly from filestore.fortinet.com CDN.
#   4. Checks only page 1 on www.fortiguard.com listing; stops immediately once existing advisories are encountered.
#   5. Reads cached release dates from .\cache\dates.json; skips docs requests for existing versions.
#   6. Respects polite random delays (3-6s) and checks for stop.flag every 500ms so stopping is instantaneous.
#   7. If rate limits are detected, stops gracefully and compiles data.js from current cache without corrupting data.

param([switch]$Full, [switch]$Offline)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cache = Join-Path $here 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$stopFlag = Join-Path $here 'stop.flag'

$ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
$headers = @{
    'User-Agent'      = $ua
    'Accept'          = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8'
    'Accept-Language' = 'en-US,en;q=0.9,th;q=0.8'
    'Cache-Control'   = 'no-cache'
}

$MIN_YEAR = 21   # FG-IR-21-xxx and newer (corresponds to FortiOS 7.0+)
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

function Polite-Sleep([int]$minMs, [int]$maxMs) {
    $duration = $rnd.Next($minMs, $maxMs)
    $elapsed = 0
    while ($elapsed -lt $duration) {
        if (Check-Stop) { return }
        $step = [Math]::Min(300, $duration - $elapsed)
        Start-Sleep -Milliseconds $step
        $elapsed += $step
    }
}

function Get-WebSafe($url, [bool]$isWww = $false, [bool]$isDocs = $false) {
    if (Check-Stop) { return $null }

    if ($isWww) {
        Polite-Sleep 3500 6000
    } elseif ($isDocs) {
        Polite-Sleep 2500 4500
    } else {
        # filestore.fortinet.com CDN: lightweight delay
        Polite-Sleep 400 800
    }

    if (Check-Stop) { return $null }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 45 -DisableKeepAlive
            return $resp.Content
        } catch {
            $msg = $_.Exception.Message
            $statusCode = 0
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}

            if ($statusCode -eq 404) {
                return $null # Not an error, simply doesn't exist
            }

            if ($statusCode -eq 429 -or $statusCode -eq 403) {
                Write-Host "  [WARN] Rate limit or blocked ($statusCode). Pausing gracefully..." -ForegroundColor Yellow
                $script:blocked = $true
                $script:notes += "Fortinet web rate-limited request ($statusCode). Progress was saved safely."
                return $null
            }

            Write-Host "  [RETRY $attempt] Failed $url ($msg)" -ForegroundColor DarkGray
            if ($attempt -lt 3) {
                Polite-Sleep 2000 4000
            }
        }
    }

    if ($isWww) {
        $script:blocked = $true
        $script:notes += "www.fortiguard.com connection refused. Progress was saved safely."
    }
    return $null
}

$prods = [ordered]@{
    fortigate     = @{ filter = 'FortiOS';       name = 'FortiOS' }
    fortianalyzer = @{ filter = 'FortiAnalyzer'; name = 'FortiAnalyzer' }
    fortimanager  = @{ filter = 'FortiManager';  name = 'FortiManager' }
    fortiproxy    = @{ filter = 'FortiProxy';    name = 'FortiProxy' }
}

$yearOk = { param($id) ([int]($id.Substring(6, 2))) -ge $MIN_YEAR }
$have = { param($id) (Test-Path (Join-Path $cache "$id.json")) -or (Test-Path (Join-Path $cache "$id.txt")) -or (Test-Path (Join-Path $cache "$id.none")) }

# ---------------------------------------------------------
# Step 1: Check RSS Feed from filestore.fortinet.com (Safe CDN)
# ---------------------------------------------------------
$stale = @{}
$rssNewCount = 0
if (-not $Offline) {
    Write-Host "[1/4] Checking FortiGuard RSS feed (filestore CDN)..." -ForegroundColor Cyan
    $rssContent = Get-WebSafe 'https://filestore.fortinet.com/fortiguard/rss/ir.xml' $false $false
    if ($rssContent) {
        # Check revised or new advisories in RSS
        $items = [regex]::Matches($rssContent, '(?s)<item>.*?</item>')
        foreach ($item in $items) {
            $txt = $item.Value
            $idM = [regex]::Match($txt, 'FG-IR-\d\d-\d+')
            if ($idM.Success) {
                $id = $idM.Value
                if (& $yearOk $id) {
                    $stale[$id] = $true
                    $csafM = [regex]::Match($txt, 'https://filestore\.fortinet\.com/fortiguard/psirt/csaf_[^"''\s<>]+\.json')
                    if ($csafM.Success) {
                        $f = Join-Path $cache "$id.json"
                        if ($Full -or (-not (Test-Path $f))) {
                            $csafJson = Get-WebSafe $csafM.Value $false $false
                            if ($csafJson -and $csafJson.TrimStart().StartsWith('{')) {
                                [IO.File]::WriteAllText($f, $csafJson, (New-Object Text.UTF8Encoding $false))
                                $rssNewCount++
                                Write-Host "  Downloaded from RSS: $id" -ForegroundColor Green
                            }
                        }
                    }
                }
            }
        }
    }
}

# ---------------------------------------------------------
# Step 2: Check Listing on www.fortiguard.com (Minimal requests)
# ---------------------------------------------------------
$ids = @{}
if (-not $Offline -and -not (Check-Stop)) {
    Write-Host "[2/4] Checking product advisories (incremental)..." -ForegroundColor Cyan
    foreach ($k in $prods.Keys) {
        if (Check-Stop) { break }
        # Check first page only unless new items are found
        for ($page = 1; $page -le 5; $page++) {
            if (Check-Stop) { break }
            $html = Get-WebSafe "https://www.fortiguard.com/psirt?page=$page&product=$($prods[$k].filter)" $true $false
            if (-not $html) { break }

            $found = @{}
            foreach ($m in [regex]::Matches($html, '<b>\s*(FG-IR-\d\d-\d+)\s+([^<]+?)\s*</b>')) {
                $found[$m.Groups[1].Value] = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
            }
            if ($found.Count -eq 0) { break }

            $newOnThisPage = 0
            foreach ($id in $found.Keys) {
                if (-not (& $yearOk $id)) { continue }
                $ids[$id] = $found[$id]
                if ($Full -or $stale.ContainsKey($id) -or -not (& $have $id)) {
                    $newOnThisPage++
                }
            }

            Write-Host "  $k page $page : $($found.Count) found ($newOnThisPage new)"
            if ($newOnThisPage -eq 0 -and -not $Full) {
                # Stop paging immediately once all items on page are already cached!
                break
            }
        }
    }
}

# ---------------------------------------------------------
# Step 3: Download any missing CSAF JSON (prefer filestore CDN)
# ---------------------------------------------------------
$downloadedCount = 0
if (-not $Offline -and -not (Check-Stop)) {
    Write-Host "[3/4] Fetching missing advisory details..." -ForegroundColor Cyan
    foreach ($id in ($ids.Keys | Sort-Object)) {
        if (Check-Stop) { break }
        $f = Join-Path $cache "$id.json"
        $ft = Join-Path $cache "$id.txt"

        if (-not $Full -and -not $stale.ContainsKey($id) -and (& $have $id)) {
            continue
        }

        # Try direct filestore CDN URL using title slug (zero www request!)
        $slug = ($ids[$id].ToLower() -replace '[^a-z0-9]+', '-').Trim('-')
        $cdnUrl = "https://filestore.fortinet.com/fortiguard/psirt/csaf_${slug}_$($id.ToLower()).json"
        $json = Get-WebSafe $cdnUrl $false $false

        if ($json -and $json.TrimStart().StartsWith('{')) {
            [IO.File]::WriteAllText($f, $json, (New-Object Text.UTF8Encoding $false))
            $downloadedCount++
            Write-Host "  Downloaded CSAF (CDN): $id" -ForegroundColor Green
            continue
        }

        if (Check-Stop) { break }

        # Fallback to www.fortiguard.com only if CDN slug didn't match
        $pageHtml = Get-WebSafe "https://www.fortiguard.com/psirt/$id" $true $false
        if (-not $pageHtml) { continue }

        $m = [regex]::Match($pageHtml, 'https://filestore\.fortinet\.com/fortiguard/psirt/csaf_[^"''\s<>]+\.json')
        if ($m.Success) {
            $json = Get-WebSafe $m.Value $false $false
            if ($json) {
                [IO.File]::WriteAllText($f, $json, (New-Object Text.UTF8Encoding $false))
                $downloadedCount++
                Write-Host "  Downloaded CSAF: $id" -ForegroundColor Green
            }
            continue
        }

        # Legacy advisory without CSAF: keep HTML text
        $tt = [regex]::Match($pageHtml, '<title>(.*?)</title>', 'Singleline').Groups[1].Value.Trim()
        $cleanTxt = [System.Net.WebUtility]::HtmlDecode(($pageHtml -replace '(?s)<script.*?</script>', ' ' -replace '(?s)<style.*?</style>', ' ' -replace '<[^>]+>', ' ' -replace '\s+', ' '))
        $idxAff = $cleanTxt.IndexOf('Affected Products')
        $idxCv = $cleanTxt.IndexOf('Download CVRF')
        if ($idxAff -ge 0 -and $idxCv -gt $idxAff) {
            [IO.File]::WriteAllText($ft, "$tt`n$($cleanTxt.Substring($idxAff, $idxCv - $idxAff))", (New-Object Text.UTF8Encoding $false))
            $downloadedCount++
            Write-Host "  Downloaded Text: $id" -ForegroundColor Yellow
        } else {
            [IO.File]::WriteAllText((Join-Path $cache "$id.none"), 'no data')
        }
    }
}

# ---------------------------------------------------------
# Step 4: Firmware Versions & Release Dates (docs.fortinet.com)
# ---------------------------------------------------------
$docsMap = [ordered]@{
    fortigate     = @{ p = 'fortigate';     d = 'fortios-release-notes' }
    fortianalyzer = @{ p = 'fortianalyzer'; d = 'release-notes' }
    fortimanager  = @{ p = 'fortimanager';  d = 'release-notes' }
    fortiproxy    = @{ p = 'fortiproxy';    d = 'release-notes' }
}

$datesFile = Join-Path $cache 'dates.json'
$dates = @{}
if (Test-Path $datesFile) {
    try {
        $rawDates = Get-Content $datesFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($prop in $rawDates.PSObject.Properties) {
            $h = @{}
            foreach ($subProp in $prop.Value.PSObject.Properties) {
                $h[$subProp.Name] = "$($subProp.Value)"
            }
            $dates[$prop.Name] = $h
        }
    } catch {}
}

$vlFile = Join-Path $cache 'versions.json'
$verList = @{}
if (Test-Path $vlFile) {
    try {
        $rawVl = Get-Content $vlFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($prop in $rawVl.PSObject.Properties) {
            $verList[$prop.Name] = @($prop.Value)
        }
    } catch {}
}

if (-not $Offline -and -not (Check-Stop)) {
    Write-Host "[4/4] Checking firmware release dates (cached)..." -ForegroundColor Cyan
    foreach ($k in $docsMap.Keys) {
        if (Check-Stop) { break }
        $dp = $docsMap[$k].p
        $dd = $docsMap[$k].d
        if (-not $dates.ContainsKey($k)) { $dates[$k] = @{} }

        $root = Get-WebSafe "https://docs.fortinet.com/document/$dp/7.4.8/$dd" $false $true
        if (-not $root) { continue }

        $foundVers = [regex]::Matches($root, "/document/$dp/(\d+\.\d+\.\d+)/$dd") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $vers = @($foundVers | Where-Object { [int]($_.Split('.')[0]) -ge 7 })
        if ($vers.Count -gt 0) { $verList[$k] = $vers }

        $clM = [regex]::Match($root, "/document/$dp/[\d.]+/$dd/(\d+)/change-log")
        $clId = if ($clM.Success) { $clM.Groups[1].Value } else { $null }

        $missingDates = @($vers | Where-Object { -not $dates[$k].ContainsKey($_) -or $Full })
        if ($missingDates.Count -gt 0) {
            Write-Host "  $k has $($missingDates.Count) new release date(s) to fetch"
            foreach ($v in $missingDates) {
                if (Check-Stop) { break }
                $dm = [regex]::Match('', 'x')
                $tryIds = @($clId)
                for ($t = 0; $t -lt 2 -and -not $dm.Success; $t++) {
                    if ($t -eq 1) {
                        $rp = Get-WebSafe "https://docs.fortinet.com/document/$dp/$v/$dd" $false $true
                        $c2 = if ($rp) { [regex]::Match($rp, "/document/$dp/$([regex]::Escape($v))/$dd/(\d+)/change-log") } else { $null }
                        if (-not $c2 -or -not $c2.Success -or $c2.Groups[1].Value -eq $clId) { break }
                        $tryIds = @($c2.Groups[1].Value)
                    }
                    if (-not $tryIds[0]) { continue }
                    $pg = Get-WebSafe "https://docs.fortinet.com/document/$dp/$v/$dd/$($tryIds[0])/change-log" $false $true
                    if (-not $pg) { continue }
                    $tb = [regex]::Match($pg, '(?s)<table.*?</table>').Value -replace '<[^>]+>', ' ' -replace '\s+', ' '
                    if ($tb -notmatch '^\s*Date\s+Change') { continue }
                    $dm = [regex]::Match($tb, '(\d{4}-\d{2}-\d{2})\s+Initial release')
                    if (-not $dm.Success) { $dm = [regex]::Match($tb, '(\d{4}-\d{2}-\d{2})') }
                }
                if ($dm.Success) {
                    $dates[$k][$v] = $dm.Groups[1].Value
                    Write-Host "    $k $v -> $($dm.Groups[1].Value)"
                }
            }
            [IO.File]::WriteAllText($datesFile, ($dates | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
            [IO.File]::WriteAllText($vlFile, ($verList | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
        }
    }
}

if ($script:stopped) {
    Write-Host "`n[STOPPED] Stopped by user request. Compiling existing cache into data.js..." -ForegroundColor Yellow
} elseif ($script:blocked) {
    Write-Host "`n[NOTICE] Rate limit paused. Compiling existing cache into data.js..." -ForegroundColor Yellow
}

# ---------------------------------------------------------
# Step 5: Convert all cached JSON/TXT into data.js
# ---------------------------------------------------------
Write-Host "Compiling data.js from cache..." -ForegroundColor Cyan

function Parse-Range($s, $name) {
    if ($s -notmatch ('^' + [regex]::Escape($name) + '\s+(.+)$')) { return $null }
    $r = $Matches[1].Trim()
    $e = @{}
    foreach ($part in $r.Split('|')) {
        if ($part -match '^>=\s*([\d.]+)') { $e.si = $Matches[1] }
        elseif ($part -match '^>\s*([\d.]+)') { $e.se = $Matches[1] }
        elseif ($part -match '^<=\s*([\d.]+)') { $e.ei = $Matches[1] }
        elseif ($part -match '^<\s*([\d.]+)') { $e.ee = $Matches[1] }
        elseif ($part -match '^(\d+\.\d+) all versions') { $e.si = "$($Matches[1]).0"; $e.ei = "$($Matches[1]).9999" }
        elseif ($part -match '^=?\s*([\d.]+)$') { $e.v = $Matches[1] }
        else { return $null }
    }
    return $e
}

$out = [ordered]@{}
foreach ($k in $prods.Keys) { $out[$k] = New-Object System.Collections.ArrayList }

foreach ($file in Get-ChildItem $cache -Filter 'FG-IR-*.json') {
    try {
        $d = Get-Content $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $id = $d.document.tracking.id
        foreach ($v in $d.vulnerabilities) {
            $sc = $null
            foreach ($s in $v.scores) { if ($s.cvss_v3) { $sc = $s.cvss_v3; break } }
            if (-not $sc) { continue }
            $sev = "$($sc.baseSeverity)".ToUpper()
            if ($sev -ne 'HIGH' -and $sev -ne 'CRITICAL') { continue }

            foreach ($k in $prods.Keys) {
                $name = $prods[$k].name
                $ms = @()
                foreach ($a in @($v.product_status.known_affected)) {
                    $r = Parse-Range $a $name
                    if ($r) { $ms += $r }
                }
                if ($ms.Count -eq 0) { continue }

                $fix = @()
                foreach ($rem in @($v.remediations)) {
                    foreach ($line in ("$($rem.details)" -split "`n")) {
                        $line = $line.Trim()
                        if ($line -match ('^' + [regex]::Escape($name) + '\s+([\d.]+):\s*Upgrade to ([\d.]+) or above')) {
                            $fix += @{ b = $Matches[1]; v = $Matches[2] }
                        } elseif ($line -match ('^' + [regex]::Escape($name) + '\s+([\d.]+):\s*(.+)$')) {
                            $fix += @{ b = $Matches[1]; t = $Matches[2] }
                        }
                    }
                }

                $desc = ($v.references | Select-Object -First 1).summary
                if (-not $desc) { $desc = $d.document.title }

                [void]$out[$k].Add([ordered]@{
                    id    = $id
                    cve   = "$($v.cve)"
                    title = $d.document.title
                    sev   = $sev
                    score = $sc.baseScore
                    pub   = "$($d.document.tracking.initial_release_date)".Substring(0, 10)
                    rev   = "$($d.document.tracking.current_release_date)".Substring(0, 10)
                    desc  = $desc
                    m     = $ms
                    fix   = $fix
                })
            }
        }
    } catch {}
}

# Parse legacy text advisories if any
foreach ($file in Get-ChildItem $cache -Filter 'FG-IR-*.txt') {
    try {
        $id = $file.BaseName
        $raw = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)
        $title = ($raw -split "`n")[0] -replace '^\s*(FG-IR-\d+-\d+\s*[-|:]?\s*)', '' -replace '\s*\|.*$', ''
        $txt = $raw.Substring($raw.IndexOf("`n") + 1)
        if ($txt -notmatch 'CVSSv3 Score\s+([\d.]+)') { continue }
        $score = [double]$Matches[1]
        $sev = if ($score -ge 9) { 'CRITICAL' } elseif ($score -ge 7) { 'HIGH' } else { continue }
        $cves = @([regex]::Matches($txt, 'CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        if ($cves.Count -eq 0) { $cves = @('N/A') }
        $pub = if ($txt -match 'Published Date\s+(\w+ \d+, \d{4})') { ([datetime]$Matches[1]).ToString('yyyy-MM-dd') } else { '' }
        $aff = if ($txt -match '(?s)Affected Products(.*?)\sSolutions') { $Matches[1] } else { '' }
        $sol = if ($txt -match '(?s)\sSolutions(.*?)(Acknowledgement|Timeline|Workaround|IR Number)') { $Matches[1] } else { '' }

        foreach ($k in $prods.Keys) {
            $name = $prods[$k].name
            $en = [regex]::Escape($name)
            $ms = @()
            foreach ($mm in [regex]::Matches($aff, "$en version (\d+\.\d+\.\d+) through (\d+\.\d+\.\d+)")) { $ms += @{ si = $mm.Groups[1].Value; ei = $mm.Groups[2].Value } }
            foreach ($mm in [regex]::Matches($aff, "$en (\d+\.\d+) all versions(?! are not affected)")) { $ms += @{ si = "$($mm.Groups[1].Value).0"; ei = "$($mm.Groups[1].Value).9999" } }
            foreach ($mm in [regex]::Matches($aff, "$en version (\d+\.\d+\.\d+) (?:and|or) (?:below|earlier|prior|lower)")) { $ms += @{ si = "$([regex]::Match($mm.Groups[1].Value,'^\d+\.\d+').Value).0"; ei = $mm.Groups[1].Value } }
            foreach ($mm in [regex]::Matches($aff, "$en version (\d+\.\d+\.\d+)(?! through)(?! (?:and|or) (?:below|earlier|prior|lower))")) { $ms += @{ v = $mm.Groups[1].Value } }
            if ($ms.Count -eq 0) { continue }

            $fix = @()
            foreach ($mm in [regex]::Matches($sol, "upgrade to $en version (\d+\.\d+)\.(\d+) or above")) {
                $fix += @{ b = $mm.Groups[1].Value; v = "$($mm.Groups[1].Value).$($mm.Groups[2].Value)" }
            }

            foreach ($c in $cves) {
                [void]$out[$k].Add([ordered]@{
                    id    = $id
                    cve   = $c
                    title = $title
                    sev   = $sev
                    score = $score
                    pub   = $pub
                    rev   = $pub
                    desc  = $title
                    m     = $ms
                    fix   = $fix
                })
            }
        }
    } catch {}
}

foreach ($k in $prods.Keys) {
    Write-Host "  $k : $($out[$k].Count) High/Critical entries"
}

$out['source']       = 'Fortinet PSIRT (FortiGuard CSAF) https://www.fortiguard.com/psirt'
$out['dates']        = $dates
$out['versions']     = $verList
$out['partial']      = [bool]($script:stopped -or $script:blocked)
$out['note']         = ($script:notes -join '; ')
$out['generated']    = (Get-Date).ToString('yyyy-MM-dd HH:mm')
$out['generatedIso'] = (Get-Date).ToUniversalTime().ToString('o')

$json = $out | ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText((Join-Path $here 'data.js'), "window.CVE_DATA = $json;", (New-Object Text.UTF8Encoding $false))

Write-Host "SUCCESS: Updated data.js successfully!" -ForegroundColor Green
