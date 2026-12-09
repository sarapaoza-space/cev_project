# Builds data.js from Palo Alto Networks PSIRT Advisories (https://security.paloaltonetworks.com/)
# Targets: PAN-OS (Next-Gen Firewall), Panorama, GlobalProtect App.
# Filters: High and Critical advisories only. Versions 10.0+ era (and GP 5.1+).
# Safe crawling design:
#   1. Uses real Chrome browser User-Agent and standard browser headers.
#   2. Prioritizes official PSIRT JSON API and static cache.
#   3. Smart incremental sync: skips cached advisory IDs unless -Full is specified.
#   4. Cache-first release dates via cache/dates.json; skips queries for cached versions.
#   5. Polite random delays (3.5s - 6s) and checks stop.flag every 300-500ms for instant stopping.
#   6. Graceful handling of HTTP 429 / 403: pauses politely and compiles data.js safely from cache.

param(
    [switch]$Full,
    [switch]$Offline
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cache = Join-Path $here 'cache'
if (-not (Test-Path $cache)) { New-Item -ItemType Directory -Force $cache | Out-Null }
$stopFlag = Join-Path $here 'stop.flag'
$datesFile = Join-Path $cache 'dates.json'
$techDocsCacheFile = Join-Path $cache 'techdocs-versions.json'

# Locale-independent English date parser (handles "Nov 24, 2026" and "Wed Nov 11 12:30:02 PST 2026")
function Parse-EnglishDateToIso([string]$rawStr) {
    if (-not $rawStr) { return $null }
    $months = @{
        'jan'=1; 'feb'=2; 'mar'=3; 'apr'=4; 'may'=5; 'jun'=6;
        'jul'=7; 'aug'=8; 'sep'=9; 'oct'=10; 'nov'=11; 'dec'=12
    }
    $s = $rawStr.Trim()
    # Format 1: "Nov 24, 2026" or "November 24, 2026"
    if ($s -match '(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+(\d{1,2}),?\s+(20\d{2})') {
        $mNum = $months[$matches[1].ToLower()]
        $dNum = [int]$matches[2]
        $yNum = [int]$matches[3]
        if ($mNum -and $dNum -ge 1 -and $dNum -le 31) {
            return ('{0:D4}-{1:D2}-{2:D2}' -f $yNum, $mNum, $dNum)
        }
    }
    # Format 2: "Wed Nov 11 12:30:02 PST 2026"
    if ($s -match '(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(\d{1,2})\s+[\d:]+\s+[A-Z]{2,5}\s+(20\d{2})') {
        $mNum = $months[$matches[1].ToLower()]
        $dNum = [int]$matches[2]
        $yNum = [int]$matches[3]
        if ($mNum -and $dNum -ge 1 -and $dNum -le 31) {
            return ('{0:D4}-{1:D2}-{2:D2}' -f $yNum, $mNum, $dNum)
        }
    }
    # Format 3: ISO YYYY-MM-DD
    if ($s -match '(20\d{2})-(\d{2})-(\d{2})') {
        return "$($matches[1])-$($matches[2])-$($matches[3])"
    }
    return $null
}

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

function Polite-Sleep([int]$minMs = 3500, [int]$maxMs = 6000) {
    if (Check-Stop) { return }
    $duration = $rnd.Next($minMs, $maxMs)
    $elapsed = 0
    while ($elapsed -lt $duration) {
        if (Check-Stop) { return }
        $step = [Math]::Min(350, $duration - $elapsed)
        Start-Sleep -Milliseconds $step
        $elapsed += $step
    }
}

function Get-WebSafe($url, [bool]$isListing = $false) {
    if (Check-Stop) { return $null }

    if ($isListing) {
        Polite-Sleep 3500 5500
    } else {
        Polite-Sleep 1000 2000
    }

    if (Check-Stop) { return $null }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 35 -DisableKeepAlive
            return $resp.Content
        } catch {
            $msg = $_.Exception.Message
            $statusCode = 0
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}

            if ($statusCode -eq 404) {
                return $null
            }

            if ($statusCode -eq 429 -or $statusCode -eq 403) {
                Write-Host "  [WARN] Rate limit or blocked ($statusCode). Gracefully compiling current cache..." -ForegroundColor Yellow
                $script:blocked = $true
                $script:notes += "Palo Alto PSIRT rate-limited request ($statusCode). Progress saved safely."
                return $null
            }

            Write-Host "  [RETRY $attempt] Failed $url ($msg)" -ForegroundColor DarkGray
            if ($attempt -lt 3) {
                Polite-Sleep 3000 5000
            }
        }
    }

    $script:blocked = $true
    $script:notes += "Connection error to Palo Alto Networks PSIRT. Preserving existing cache."
    return $null
}

# ---------------------------------------------------------
# Step 1: Load Cached Release Dates
# ---------------------------------------------------------
$releaseDates = [ordered]@{}
if (Test-Path $datesFile) {
    try {
        $raw = Get-Content -Path $datesFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($prop in $raw.PSObject.Properties) {
            $releaseDates[$prop.Name] = $prop.Value
        }
        Write-Host "[1/4] Loaded $($releaseDates.Count) release dates from cache." -ForegroundColor Cyan
    } catch {
        Write-Host "  [WARN] Could not parse dates.json, initializing fresh." -ForegroundColor Yellow
    }
}

# Try enriching with endoflife.date API if online (PAN-OS & GlobalProtect latest firmwares + release dates)
$latestPanos = @()
$latestGp = @()

if (-not $Offline -and -not (Check-Stop)) {
    try {
        Write-Host "  Checking endoflife.date for latest PAN-OS / Panorama firmwares..." -ForegroundColor DarkCyan
        $eolContent = Get-WebSafe "https://endoflife.date/api/pan-os.json" $false
        if ($eolContent) {
            $eolData = $eolContent | ConvertFrom-Json
            foreach ($cycle in $eolData) {
                $cycleName = if ($cycle.cycle) { [string]$cycle.cycle.Trim() } else { '' }
                $latestVer = if ($cycle.latest) { [string]$cycle.latest.Trim() } else { '' }
                $latestDate = if ($cycle.latestReleaseDate) { [string]$cycle.latestReleaseDate.Trim() } else { '' }
                $cycleDate = if ($cycle.releaseDate) { [string]$cycle.releaseDate.Trim() } else { '' }
                $eolVal = if ($null -ne $cycle.eol) { [string]$cycle.eol } else { '' }

                if ($latestVer -and $latestDate) {
                    $releaseDates[$latestVer] = $latestDate
                }
                if ($cycleName -and $cycleDate) {
                    $baseVer = "$cycleName.0"
                    if (-not $releaseDates.Contains($baseVer)) {
                        $releaseDates[$baseVer] = $cycleDate
                    }
                }
                if ($cycleName -match '^(\d+\.\d+)$') {
                    $mm = [double]$matches[1]
                    if ($mm -ge 10.0 -and $latestVer) {
                        $latestPanos += [ordered]@{
                            branch      = $cycleName
                            version     = $latestVer
                            releaseDate = $latestDate
                            branchDate  = $cycleDate
                            eol         = $eolVal
                        }
                    }
                }
            }
            Write-Host "  Found $($latestPanos.Count) latest PAN-OS branch releases from endoflife.date." -ForegroundColor Green
        }
    } catch {
        Write-Host "  [WARN] endoflife.date PAN-OS fetch error: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    try {
        Write-Host "  Checking endoflife.date for latest GlobalProtect firmwares..." -ForegroundColor DarkCyan
        $gpEolContent = Get-WebSafe "https://endoflife.date/api/pangp.json" $false
        if ($gpEolContent) {
            $gpEolData = $gpEolContent | ConvertFrom-Json
            foreach ($cycle in $gpEolData) {
                $cycleName = if ($cycle.cycle) { [string]$cycle.cycle.Trim() } else { '' }
                $latestVer = if ($cycle.latest) { [string]$cycle.latest.Trim() } else { '' }
                $latestDate = if ($cycle.latestReleaseDate) { [string]$cycle.latestReleaseDate.Trim() } else { '' }
                $cycleDate = if ($cycle.releaseDate) { [string]$cycle.releaseDate.Trim() } else { '' }
                $eolVal = if ($null -ne $cycle.eol) { [string]$cycle.eol } else { '' }

                if ($latestVer -and $latestDate) {
                    $releaseDates[$latestVer] = $latestDate
                }
                if ($cycleName -and $cycleDate) {
                    $baseVer = "$cycleName.0"
                    if (-not $releaseDates.Contains($baseVer)) {
                        $releaseDates[$baseVer] = $cycleDate
                    }
                }
                if ($cycleName -match '^(\d+\.\d+)$') {
                    $mm = [double]$matches[1]
                    if ($mm -ge 5.1 -and $latestVer) {
                        $latestGp += [ordered]@{
                            branch      = $cycleName
                            version     = $latestVer
                            releaseDate = $latestDate
                            branchDate  = $cycleDate
                            eol         = $eolVal
                        }
                    }
                }
            }
            Write-Host "  Found $($latestGp.Count) latest GlobalProtect branch releases from endoflife.date." -ForegroundColor Green
        }
    } catch {
        Write-Host "  [WARN] endoflife.date GlobalProtect fetch error: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# Step 1B: Sync ALL official PAN-OS & GlobalProtect firmwares from Palo Alto TechDocs sitemap.xml
# This catches every maintenance train & bugfix hotfix (e.g. 11.1.13-h18, 11.1.10-h38, 10.2.16-h14, 11.2.13-h6)
$techDocsPanosVers = @()
$techDocsGpVers = @()

if (Test-Path $techDocsCacheFile) {
    try {
        $tdCached = Get-Content -Path $techDocsCacheFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($tdCached.panos) { $techDocsPanosVers = @($tdCached.panos) }
        if ($tdCached.globalprotect) { $techDocsGpVers = @($tdCached.globalprotect) }
    } catch {}
}

if (-not $Offline -and -not (Check-Stop)) {
    try {
        Write-Host "  Syncing official firmware catalog from docs.paloaltonetworks.com/sitemap.xml..." -ForegroundColor DarkCyan
        $sitemapXml = $null
        try {
            $smResp = Invoke-WebRequest -Uri "https://docs.paloaltonetworks.com/sitemap.xml" -Headers $headers -UseBasicParsing -TimeoutSec 35 -DisableKeepAlive
            $sitemapXml = $smResp.Content
        } catch {
            Write-Host "  [WARN] Could not fetch TechDocs sitemap.xml: $($_.Exception.Message)" -ForegroundColor Yellow
        }

        if ($sitemapXml) {
            $panUrlMap = @{}
            $panMatches = [regex]::Matches($sitemapXml, '<url><loc>(https://docs\.paloaltonetworks\.com/(?:pan-os|ngfw)/[^<]*?pan-os-(\d+)-(\d+)-(\d+)(?:-h(\d+))?-addressed-issues)</loc>')
            $panRows = @()
            foreach ($m in $panMatches) {
                $m1 = [int]$m.Groups[2].Value
                $m2 = [int]$m.Groups[3].Value
                $m3 = [int]$m.Groups[4].Value
                $h  = if ($m.Groups[5].Value) { [int]$m.Groups[5].Value } else { 0 }
                $branchStr = "$m1.$m2"
                if ([double]$branchStr -lt 10.0) { continue }
                $verStr = "$m1.$m2.$m3" + $(if ($h -gt 0) { "-h$h" } else { "" })
                $urlStr = $m.Groups[1].Value
                if (-not $panUrlMap.ContainsKey($verStr)) {
                    $panUrlMap[$verStr] = $urlStr
                    $panRows += [PSCustomObject]@{
                        Branch = $branchStr
                        Train  = "$m1.$m2.$m3"
                        Ver    = $verStr
                        Sort   = [int64]$m1*10000000000L + [int64]$m2*100000000L + [int64]$m3*100000L + [int64]$h
                        Url    = $urlStr
                    }
                }
            }

            $gpMatches = [regex]::Matches($sitemapXml, 'globalprotect-(?:app-)?(\d+)-(\d+)-(\d+)(?:-(c|h)(\d+))?-addressed-issues')
            $gpSet = @{}
            foreach ($gm in $gpMatches) {
                $gv = "$($gm.Groups[1].Value).$($gm.Groups[2].Value).$($gm.Groups[3].Value)"
                if ($gm.Groups[5].Value) { $gv += "-$($gm.Groups[4].Value)$($gm.Groups[5].Value)" }
                if ([double]"$($gm.Groups[1].Value).$($gm.Groups[2].Value)" -ge 5.1) {
                    $gpSet[$gv] = $true
                }
            }

            if ($panRows.Count -gt 0) {
                $techDocsPanosVers = @($panUrlMap.Keys)
            }
            if ($gpSet.Count -gt 0) {
                $techDocsGpVers = @($gpSet.Keys)
            }

            # Save TechDocs discovered version cache
            [ordered]@{
                updated       = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                panos         = @($techDocsPanosVers)
                globalprotect = @($techDocsGpVers)
            } | ConvertTo-Json -Depth 3 | Set-Content -Path $techDocsCacheFile -Encoding UTF8

            Write-Host "  TechDocs catalog: $($techDocsPanosVers.Count) PAN-OS releases, $($techDocsGpVers.Count) GlobalProtect releases discovered." -ForegroundColor Green

            # Fetch exact release dates (<div class="updated-on-date">) for latest-per-train versions missing from dates.json
            $activeBranches = @('10.2', '11.1', '11.2', '12.1', '12.2', '12.3')
            $latestPerTrain = $panRows |
                Where-Object { $_.Branch -in $activeBranches -or [double]$_.Branch -ge 12.1 } |
                Group-Object Train |
                ForEach-Object { $_.Group | Sort-Object Sort -Descending | Select-Object -First 1 } |
                Sort-Object Sort -Descending

            $needDateRows = @($latestPerTrain | Where-Object { -not $releaseDates.Contains($_.Ver) })
            if ($needDateRows.Count -gt 0) {
                $cap = [Math]::Min(60, $needDateRows.Count)
                Write-Host "  Fetching official release dates from TechDocs for $cap uncached latest maintenance releases..." -ForegroundColor DarkCyan
                $fetchedDates = 0
                for ($idx = 0; $idx -lt $cap; $idx++) {
                    if (Check-Stop) { break }
                    $row = $needDateRows[$idx]
                    Polite-Sleep 350 700
                    if (Check-Stop) { break }
                    try {
                        $pResp = Invoke-WebRequest -Uri $row.Url -Headers $headers -UseBasicParsing -TimeoutSec 20 -DisableKeepAlive
                        $dm = [regex]::Match($pResp.Content, 'updated-on-date[^>]*>([^<]+)<')
                        if ($dm.Success) {
                            $isoD = Parse-EnglishDateToIso $dm.Groups[1].Value
                            if ($isoD) {
                                $releaseDates[$row.Ver] = $isoD
                                $fetchedDates++
                            }
                        }
                    } catch {}
                }
                Write-Host "  Retrieved $fetchedDates exact release dates from Palo Alto TechDocs." -ForegroundColor Green
            }
        }
    } catch {
        Write-Host "  [WARN] TechDocs sync error: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------
# Step 2: Fetch Advisories (High & Critical + Exploited OSS Security Bulletins) from Palo Alto PSIRT
# ---------------------------------------------------------
if (-not $Offline -and -not (Check-Stop)) {
    Write-Host "[2/4] Fetching Advisories from Palo Alto Networks PSIRT..." -ForegroundColor Cyan
    
    $ossBulletinsToCheck = @()
    $productQueries = @('PAN-OS', 'Panorama', 'GlobalProtect+App')
    foreach ($pq in $productQueries) {
        if (Check-Stop) { break }
        $url = "https://security.paloaltonetworks.com/json?limit=250&product=$pq&sort=-date"
        Write-Host "  Fetching product feed: $pq ..." -ForegroundColor DarkGray
        $json = Get-WebSafe $url $true
        if (-not $json) { continue }

        try {
            $items = $json | ConvertFrom-Json
            if (-not $items -or $items.Count -eq 0) { continue }

            $newCount = 0
            $keptCount = 0
            foreach ($item in $items) {
                if (-not $item.ID) { continue }
                $id = $item.ID.Trim()
                $bSev = if ($item.baseSeverity) { $item.baseSeverity.ToUpper().Trim() } else { '' }
                $tSev = if ($item.threatSeverity) { $item.threatSeverity.ToUpper().Trim() } else { '' }
                $sSev = if ($item.severity) { $item.severity.ToUpper().Trim() } else { '' }

                # Also queue Security Bulletins covering OSS CVEs fixed in PAN-OS (e.g. PAN-SA-2026-0015 / CVE-2026-46300)
                if ($pq -eq 'PAN-OS' -and $id -like 'PAN-SA-*' -and $item.title -match 'Security Bulletin:.*OSS CVEs Fixed in PAN-OS') {
                    $ossBulletinsToCheck += $item
                }

                if ($bSev -notin @('CRITICAL','HIGH') -and $tSev -notin @('CRITICAL','HIGH') -and $sSev -notin @('CRITICAL','HIGH')) {
                    continue
                }

                $keptCount++
                $cachePath = Join-Path $cache "$id.json"

                if (-not (Test-Path $cachePath)) { $newCount++ }
                $itemJson = $item | ConvertTo-Json -Depth 6 -Compress
                [IO.File]::WriteAllText($cachePath, $itemJson, (New-Object Text.UTF8Encoding $false))
            }
            Write-Host "  $pq : $keptCount High/Critical advisories ($newCount new)" -ForegroundColor Green
        } catch {
            Write-Host "  [WARN] Failed to parse JSON for $pq - $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # Step 2B: Parse OSS Security Bulletins (like PAN-SA-2026-0015 -> CVE-2026-46300) so latest hotfix security fixes are tracked
    foreach ($bul in $ossBulletinsToCheck) {
        if (Check-Stop) { break }
        $bulId = $bul.ID.Trim()
        Write-Host "  Checking OSS Security Bulletin $bulId for fixed PAN-OS CVEs..." -ForegroundColor DarkCyan
        $bulHtml = Get-WebSafe "https://security.paloaltonetworks.com/$bulId" $false
        if (-not $bulHtml) { continue }

        $isExploited = ($bulHtml -match 'Exploitation of .*? has been observed')
        $exploitNote = ''
        if ($bulHtml -match '(Exploitation of [^<]+)') {
            $exploitNote = ($matches[1] -replace '\s+', ' ').Trim()
        }

        $rowMatches = [regex]::Matches($bulHtml, '(?s)<tr>\s*<td>\s*(CVE-\d{4}-\d+)\s*</td>\s*<td>(.*?)</td>\s*</tr>')
        foreach ($rm in $rowMatches) {
            $cveId = $rm.Groups[1].Value.Trim()
            $rawSummary = ($rm.Groups[2].Value -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ' -replace '\s+', ' ').Trim()
            $fixedVers = @([regex]::Matches($rawSummary, '\b(1\d\.\d+\.\d+(?:-h\d+)?)\b') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
            if ($fixedVers.Count -eq 0) { continue }

            # Group fixes by PAN-OS branch to build exact version/affected/fixed arrays
            $byBranch = [ordered]@{}
            foreach ($fv in $fixedVers) {
                if ($fv -match '^(\d+\.\d+)\.') {
                    $br = $matches[1]
                    if (-not $byBranch.Contains($br)) { $byBranch[$br] = @() }
                    $byBranch[$br] += $fv
                }
            }

            $verArr = @()
            $affArr = @()
            $fixArr = @()
            foreach ($br in $byBranch.Keys) {
                $bVers = @($byBranch[$br])
                $verArr += "PAN-OS $br"
                $affArr += (($bVers | ForEach-Object { "< $_" }) -join ', ')
                $fixArr += (($bVers | ForEach-Object { ">= $_" }) -join ', ')
            }

            $shortName = ($rawSummary -replace '\.\s*This CVE is fixed.*$', '').Trim()
            if (-not $shortName) { $shortName = "OSS CVE Fixed in PAN-OS ($bulId)" }
            $titleSuffix = if ($isExploited) { " [Exploited - $bulId]" } else { " [$bulId]" }

            $synObj = [ordered]@{
                ID             = $cveId
                title          = "PAN-OS: $shortName$titleSuffix"
                baseSeverity   = 'HIGH'
                threatSeverity = if ($isExploited) { 'HIGH' } else { 'MEDIUM' }
                severity       = 'HIGH'
                baseScore      = 7.8
                threatScore    = if ($isExploited) { 8.4 } else { 7.8 }
                date           = $bul.date
                updated        = if ($bul.updated) { $bul.updated } else { $bul.date }
                product        = @('PAN-OS', 'Panorama')
                version        = @($verArr)
                affected       = @($affArr)
                fixed          = @($fixArr)
                affected_list  = @()
                problem        = @([ordered]@{ value = "$rawSummary" + $(if ($exploitNote) { "`n`nExploitation Status: $exploitNote" } else { "" }) })
                solution       = @([ordered]@{ value = "Fixed in PAN-OS versions: $($fixedVers -join ', ') and later. (Source: Palo Alto Security Bulletin $bulId)" })
                work_around    = @([ordered]@{ value = "Restrict management interface access strictly to trusted internal IP addresses per Palo Alto Networks best practices." })
                url            = "https://security.paloaltonetworks.com/$bulId"
            }

            $cveCachePath = Join-Path $cache "$cveId.json"
            $synJson = $synObj | ConvertTo-Json -Depth 6 -Compress
            [IO.File]::WriteAllText($cveCachePath, $synJson, (New-Object Text.UTF8Encoding $false))
            Write-Host "  Parsed $cveId from $bulId ($($fixedVers.Count) fixed PAN-OS releases)" -ForegroundColor Green
        }
    }
}

# ---------------------------------------------------------
# Step 3: Load all cached advisory JSON files from disk
# ---------------------------------------------------------
Write-Host "[3/4] Aggregating advisories from local cache..." -ForegroundColor Cyan
$allAdvisories = @()
$cacheFiles = Get-ChildItem -Path $cache -Filter '*.json' | Where-Object { $_.Name -notin @('dates.json', 'techdocs-versions.json') }

foreach ($f in $cacheFiles) {
    try {
        $content = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
        $parsed = $content | ConvertFrom-Json
        if ($parsed.ID) {
            $allAdvisories += $parsed
        }
    } catch {}
}
Write-Host "  Total cached advisories loaded: $($allAdvisories.Count)" -ForegroundColor Green

# ---------------------------------------------------------
# Step 4: Parse, Filter, and Categorize Advisories
# ---------------------------------------------------------
Write-Host "[4/4] Processing versions, release dates, and compiling data.js..." -ForegroundColor Cyan

# Extract release dates mentioned in solution text: e.g. "10.2.9-h1 (Released 4/14/24)"
foreach ($adv in $allAdvisories) {
    if ($adv.solution) {
        $solText = ($adv.solution | ForEach-Object { if ($_.value) { $_.value } else { $_ } }) -join "`n"
        $matches = [regex]::Matches($solText, '(\d+\.\d+\.[\w-]+)\s*\(Released\s*([\d/-]+)\)')
        foreach ($m in $matches) {
            $vKey = $m.Groups[1].Value.Trim()
            $rawDate = $m.Groups[2].Value.Trim()
            try {
                $dt = [DateTime]::Parse($rawDate)
                $isoDate = $dt.ToString('yyyy-MM-dd')
                if (-not $releaseDates.Contains($vKey)) {
                    $releaseDates[$vKey] = $isoDate
                }
            } catch {}
        }
    }
}

# Save updated dates.json
$releaseDates | ConvertTo-Json -Depth 2 | Set-Content -Path $datesFile -Encoding UTF8

$panosList = @()
$panoramaList = @()
$gpList = @()

$panosVersionsFound = @{}
$panoramaVersionsFound = @{}
$gpVersionsFound = @{}

$knownPanBranches = @('10.0', '10.1', '10.2', '11.0', '11.1', '11.2', '12.1', '12.2', '12.3')
$knownGpBranches = @('5.1', '5.2', '5.3', '6.0', '6.1', '6.2', '6.3', '6.4')

# Always include latest released firmwares fetched from endoflife.date
foreach ($lr in $latestPanos) {
    if ($lr.version) {
        $panosVersionsFound[$lr.version] = $true
        $panoramaVersionsFound[$lr.version] = $true
    }
}
foreach ($lr in $latestGp) {
    if ($lr.version) {
        $gpVersionsFound[$lr.version] = $true
    }
}

# Always include all official PAN-OS & GlobalProtect firmwares discovered from Palo Alto TechDocs sitemap
foreach ($tv in $techDocsPanosVers) {
    if ($tv) {
        $panosVersionsFound[$tv] = $true
        $panoramaVersionsFound[$tv] = $true
    }
}
foreach ($gv in $techDocsGpVers) {
    if ($gv) {
        $gpVersionsFound[$gv] = $true
    }
}

foreach ($k in $releaseDates.Keys) {
    $c = $k.Trim()
    foreach ($b in $knownPanBranches) {
        if ($c -match "^$([regex]::Escape($b))\.\d+") {
            $panosVersionsFound[$c] = $true
            $panoramaVersionsFound[$c] = $true
        }
    }
    foreach ($b in $knownGpBranches) {
        if ($c -match "^$([regex]::Escape($b))\.\d+") {
            $gpVersionsFound[$c] = $true
        }
    }
}

function Extract-ProductData($adv, [string]$prodPattern, [double]$minMajor, [double]$maxMajor) {
    $affList = @()
    if ($adv.affected_list) {
        foreach ($av in @($adv.affected_list)) {
            if ($av -match "^($prodPattern)\s+(\d+\.\d+(?:\.\d+)?(?:-[hc]\d+)?)$") {
                $verNum = $matches[2]
                if ($verNum -match '^(\d+\.\d+)') {
                    $mm = [double]$matches[1]
                    if ($mm -ge $minMajor -and $mm -le $maxMajor) {
                        $affList += $verNum
                    }
                }
            }
        }
    }

    $ranges = @()
    $fixes = @()
    $vArr = @($adv.version)
    $aArr = @($adv.affected)
    $fArr = @($adv.fixed)

    for ($i = 0; $i -lt $vArr.Count; $i++) {
        $vName = [string]$vArr[$i]
        if (-not $vName) { continue }
        if ($vName -match "^($prodPattern)(?:\s+(\d+\.\d+))?") {
            $branchNum = $matches[2]
            if ($branchNum) {
                $mm = [double]$branchNum
                if ($mm -lt $minMajor -or $mm -gt $maxMajor) { continue }
            }
            $affStr = if ($i -lt $aArr.Count) { [string]$aArr[$i] } else { '' }
            $fixStr = if ($i -lt $fArr.Count) { [string]$fArr[$i] } else { '' }
            if ($affStr -eq 'None' -and $fixStr -eq 'All') { continue }

            if ($affStr -or $fixStr) {
                $ranges += [ordered]@{
                    version  = $vName.Trim()
                    affected = $affStr
                    fixed    = $fixStr
                }
            }
            if ($fixStr -and $fixStr -ne 'None' -and $fixStr -ne 'All') {
                foreach ($m in [regex]::Matches($fixStr, '\d+\.\d+\.\d+(?:-[hc]\d+)?')) {
                    $fv = $m.Value
                    if ($fv -match '^(\d+\.\d+)') {
                        $fmm = [double]$matches[1]
                        if ($fmm -ge $minMajor -and $fmm -le $maxMajor) {
                            $fixes += $fv
                        }
                    }
                }
            }
        }
    }

    $fixes = @($fixes | Select-Object -Unique)
    $affList = @($affList | Select-Object -Unique)
    return @{
        affList = $affList
        ranges  = $ranges
        fixes   = $fixes
    }
}

foreach ($adv in $allAdvisories) {
    $id = $adv.ID
    $title = if ($adv.title) { $adv.title.Trim() } else { $id }
    
    # Use baseSeverity first (standard CVSS 3.x/4.0), fallback to threatSeverity / severity
    $bSev = if ($adv.baseSeverity) { $adv.baseSeverity.ToUpper().Trim() } else { '' }
    $tSev = if ($adv.threatSeverity) { $adv.threatSeverity.ToUpper().Trim() } else { '' }
    $sev = if ($bSev -in @('CRITICAL','HIGH')) { $bSev } elseif ($tSev -in @('CRITICAL','HIGH')) { $tSev } else { 'HIGH' }

    $score = if ($adv.baseScore) { [double]$adv.baseScore } elseif ($adv.threatScore) { [double]$adv.threatScore } else { 7.5 }
    $pubDate = if ($adv.date) { $adv.date.Substring(0, [Math]::Min(10, $adv.date.Length)) } else { '' }
    $updDate = if ($adv.updated) { $adv.updated.Substring(0, [Math]::Min(10, $adv.updated.Length)) } else { $pubDate }

    $desc = ''
    if ($adv.problem) {
        $desc = (@($adv.problem) | ForEach-Object { if ($_.value) { $_.value } else { $_.ToString() } }) -join "`n`n"
    }
    if (-not $desc -and $adv.description) { $desc = [string]$adv.description }

    $solutionText = ''
    if ($adv.solution) {
        $solutionText = (@($adv.solution) | ForEach-Object { if ($_.value) { $_.value } else { $_.ToString() } }) -join "`n`n"
    }
    $workaroundText = ''
    if ($adv.work_around) {
        $workaroundText = (@($adv.work_around) | ForEach-Object { if ($_.value) { $_.value } else { $_.ToString() } }) -join "`n`n"
    }

    $prods = @($adv.product)

    $advUrl = if ($adv.url) { [string]$adv.url } else { "https://security.paloaltonetworks.com/$id" }

    # 1. Check PAN-OS (10.0 - 19.9)
    $panData = Extract-ProductData $adv 'PAN-OS(?:\s+Firewall)?' 10.0 19.9
    if ($panData.affList.Count -gt 0 -or $panData.ranges.Count -gt 0 -or $panData.fixes.Count -gt 0) {
        $panosList += [ordered]@{
            id         = $id
            title      = $title
            sev        = $sev
            score      = $score
            pub        = $pubDate
            rev        = $updDate
            desc       = $desc
            solution   = $solutionText
            workaround = $workaroundText
            affList    = @($panData.affList)
            ranges     = @($panData.ranges)
            fixes      = @($panData.fixes)
            url        = $advUrl
        }
        foreach ($v in $panData.affList) { $panosVersionsFound[$v] = $true }
        foreach ($v in $panData.fixes)   { $panosVersionsFound[$v] = $true }

        # 2. Check Panorama (uses PAN-OS/Panorama versions 10.0+, unless explicitly not impacted)
        $panoNotImpacted = ($desc -match 'Panorama.*?not impacted')
        if (-not $panoNotImpacted -or ($prods -contains 'Panorama')) {
            $panoramaList += [ordered]@{
                id         = $id
                title      = $title
                sev        = $sev
                score      = $score
                pub        = $pubDate
                rev        = $updDate
                desc       = $desc
                solution   = $solutionText
                workaround = $workaroundText
                affList    = @($panData.affList)
                ranges     = @($panData.ranges)
                fixes      = @($panData.fixes)
                url        = $advUrl
            }
            foreach ($v in $panData.affList) { $panoramaVersionsFound[$v] = $true }
            foreach ($v in $panData.fixes)   { $panoramaVersionsFound[$v] = $true }
        }
    }

    # 3. Check GlobalProtect App (5.0 - 9.9)
    $gpData = Extract-ProductData $adv 'GlobalProtect(?:\s+UWP)?(?:\s+App)?' 5.0 9.9
    if ($gpData.affList.Count -gt 0 -or $gpData.ranges.Count -gt 0 -or $gpData.fixes.Count -gt 0) {
        $gpList += [ordered]@{
            id         = $id
            title      = $title
            sev        = $sev
            score      = $score
            pub        = $pubDate
            rev        = $updDate
            desc       = $desc
            solution   = $solutionText
            workaround = $workaroundText
            affList    = @($gpData.affList)
            ranges     = @($gpData.ranges)
            fixes      = @($gpData.fixes)
            url        = "https://security.paloaltonetworks.com/$id"
        }
        foreach ($v in $gpData.affList) { $gpVersionsFound[$v] = $true }
        foreach ($v in $gpData.fixes)   { $gpVersionsFound[$v] = $true }
    }
}

# Sort advisories newest first, CRITICAL before HIGH
$sortAdv = {
    param($list)
    return @($list | Sort-Object -Property @{Expression={$_.pub}; Descending=$true}, @{Expression={$_.score}; Descending=$true})
}
$panosList    = & $sortAdv $panosList
$panoramaList = & $sortAdv $panoramaList
$gpList       = & $sortAdv $gpList

function Sort-VersionList($verList, [double]$minMajor, [double]$maxMajor) {
    $filtered = $verList | Where-Object {
        $c = $_.Trim()
        if ($c -match '^(\d+\.\d+)\.\d+(?:-[hc]\d+)?$') {
            $mm = [double]$matches[1]
            return ($mm -ge $minMajor -and $mm -le $maxMajor)
        }
        return $false
    }
    
    $unique = @($filtered | Select-Object -Unique)
    return @($unique | Sort-Object {
        $parts = $_ -split '[-.]'
        $m1 = if ($parts.Length -ge 1) { [int64]($parts[0] -replace '\D','') } else { 0L }
        $m2 = if ($parts.Length -ge 2) { [int64]($parts[1] -replace '\D','') } else { 0L }
        $m3 = if ($parts.Length -ge 3) { [int64]($parts[2] -replace '\D','') } else { 0L }
        $h  = if ($_ -match '-[hc](\d+)') { [int64]$matches[1] } else { 0L }
        return ($m1 * 10000000000L + $m2 * 100000000L + $m3 * 100000L + $h)
    } -Descending)
}

$sortedPanosVers    = Sort-VersionList $panosVersionsFound.Keys 10.0 19.9
$sortedPanoramaVers = Sort-VersionList $panoramaVersionsFound.Keys 10.0 19.9
$sortedGpVers       = Sort-VersionList $gpVersionsFound.Keys 5.1 9.9

# Fallback: if offline or endoflife.date unavailable, derive latestReleases from sorted version lists
if ($latestPanos.Count -eq 0) {
    $seenB = @{}
    foreach ($v in $sortedPanosVers) {
        if ($v -match '^(\d+\.\d+)\.') {
            $b = $matches[1]
            if (-not $seenB.ContainsKey($b)) {
                $seenB[$b] = $true
                $rd = if ($releaseDates.Contains($v)) { $releaseDates[$v] } else { '' }
                $latestPanos += [ordered]@{ branch = $b; version = $v; releaseDate = $rd; branchDate = ''; eol = '' }
            }
        }
    }
}
if ($latestGp.Count -eq 0) {
    $seenB = @{}
    foreach ($v in $sortedGpVers) {
        if ($v -match '^(\d+\.\d+)\.') {
            $b = $matches[1]
            if (-not $seenB.ContainsKey($b)) {
                $seenB[$b] = $true
                $rd = if ($releaseDates.Contains($v)) { $releaseDates[$v] } else { '' }
                $latestGp += [ordered]@{ branch = $b; version = $v; releaseDate = $rd; branchDate = ''; eol = '' }
            }
        }
    }
}

# Build latestTrains map per branch (latest hotfix for every maintenance train, e.g. 11.1.16-h6, 11.1.13-h18, 11.1.10-h38...)
function Build-LatestTrains($sortedVers, $datesDict) {
    $byBranch = [ordered]@{}
    $seenTrain = @{}
    foreach ($v in $sortedVers) {
        if ($v -match '^(\d+\.\d+)\.(\d+)(?:-[hc]\d+)?$') {
            $br = $matches[1]
            $tr = "$br.$($matches[2])"
            if (-not $seenTrain.ContainsKey($tr)) {
                $seenTrain[$tr] = $true
                if (-not $byBranch.Contains($br)) { $byBranch[$br] = @() }
                $rd = if ($datesDict.Contains($v)) { $datesDict[$v] } else { '' }
                $byBranch[$br] += [ordered]@{
                    train       = $tr
                    version     = $v
                    releaseDate = $rd
                }
            }
        }
    }
    return $byBranch
}

$latestPanosTrains = Build-LatestTrains $sortedPanosVers $releaseDates
$latestGpTrains    = Build-LatestTrains $sortedGpVers $releaseDates

# Format Thai date string for update banner
$now = Get-Date
$thaiMonths = @('', 'มกราคม', 'กุมภาพันธ์', 'มีนาคม', 'เมษายน', 'พฤษภาคม', 'มิถุนายน', 'กรกฎาคม', 'สิงหาคม', 'กันยายน', 'ตุลาคม', 'พฤศจิกายน', 'ธันวาคม')
$thaiYear = $now.Year + 543
$thaiFormatted = "$($now.Day) $($thaiMonths[$now.Month]) $thaiYear เวลา $($now.ToString('HH:mm:ss')) น."

$finalData = [ordered]@{
    updated        = $now.ToString('yyyy-MM-dd HH:mm:ss')
    updatedThai    = $thaiFormatted
    notes          = @($script:notes)
    total          = $allAdvisories.Count
    panos          = @($panosList)
    panorama       = @($panoramaList)
    globalprotect  = @($gpList)
    versions       = [ordered]@{
        panos         = @($sortedPanosVers)
        panorama      = @($sortedPanoramaVers)
        globalprotect = @($sortedGpVers)
    }
    latestReleases = [ordered]@{
        panos         = @($latestPanos)
        panorama      = @($latestPanos)
        globalprotect = @($latestGp)
    }
    latestTrains   = [ordered]@{
        panos         = $latestPanosTrains
        panorama      = $latestPanosTrains
        globalprotect = $latestGpTrains
    }
    dates          = $releaseDates
}

$dataJsPath = Join-Path $here 'data.js'
$jsonStr = $finalData | ConvertTo-Json -Depth 6
$jsContent = "window.CVE_DATA = $jsonStr;"
[IO.File]::WriteAllText($dataJsPath, $jsContent, (New-Object Text.UTF8Encoding $false))

Write-Host "==========================================================" -ForegroundColor Green
Write-Host " Data compilation completed successfully!" -ForegroundColor Green
Write-Host "   PAN-OS Advisories (10.0+):       $($panosList.Count)" -ForegroundColor White
Write-Host "   Panorama Advisories (10.0+):     $($panoramaList.Count)" -ForegroundColor White
Write-Host "   GlobalProtect Advisories (5.1+): $($gpList.Count)" -ForegroundColor White
Write-Host "   PAN-OS Versions tracked:         $($sortedPanosVers.Count)" -ForegroundColor White
Write-Host "   GlobalProtect Versions tracked:  $($sortedGpVers.Count)" -ForegroundColor White
Write-Host "   Saved to:                        $dataJsPath" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Green
