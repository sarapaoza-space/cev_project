# Updates lifecycle-data.js separately from update-data.ps1 (CVE updater)
# 1. Fetches latest software lifecycle milestones (GA, EOES, EOS) from endoflife.date API v1
# 2. Scans docs.fortinet.com for any new major/minor branches and release dates
# 3. Compiles both Software (Firmware) Lifecycle and Hardware Appliance EOO/LSED/EOS matrices into lifecycle-data.js

param([switch]$Offline)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cache = Join-Path $here 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$stopFlag = Join-Path $here 'stop-lifecycle.flag'

$ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
$headers = @{
    'User-Agent' = $ua
    'Accept'     = 'application/json,text/html,*/*;q=0.8'
}

function Check-Stop {
    return (Test-Path $stopFlag)
}

Write-Host "[1/3] Checking Fortinet Software Lifecycle from endoflife.date API..." -ForegroundColor Cyan

# Base Software Lifecycle Data (Fallback + Extended Support details per CSB-260330-1)
$sw = [ordered]@{
    fortigate = @(
        [ordered]@{ branch = '8.0'; ga = '2026-04-21'; eoes = '2029-04-21'; eos = '2030-10-21'; extended = $false; note = 'Feature Branch ล่าสุด (Active Engineering 36 เดือน + Must-Fix 18 เดือน)' },
        [ordered]@{ branch = '7.6'; ga = '2024-07-25'; eoes = '2028-07-25'; eos = '2030-01-25'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (CSB-260330-1) เหมาะสำหรับการใช้งานระยะยาว' },
        [ordered]@{ branch = '7.4'; ga = '2023-05-11'; eoes = '2027-05-11'; eos = '2028-11-11'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (CSB-260330-1) เสถียรและได้รับความนิยมสูงสุด' },
        [ordered]@{ branch = '7.2'; ga = '2022-03-31'; eoes = '2025-03-31'; eos = '2026-09-30'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — แนะนำวางแผนอัปเกรดเป็น 7.4 หรือ 7.6' },
        [ordered]@{ branch = '7.0'; ga = '2021-03-30'; eoes = '2024-03-30'; eos = '2025-09-30'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — ไม่มีการออกแพตช์แก้ CVE ใหม่อีกต่อไป' },
        [ordered]@{ branch = '6.4'; ga = '2020-03-31'; eoes = '2023-03-31'; eos = '2024-09-30'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — รุ่นเก่า (Legacy Branch)' },
        [ordered]@{ branch = '6.2'; ga = '2019-03-28'; eoes = '2022-03-28'; eos = '2023-09-28'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — รุ่นเก่า (Legacy Branch)' }
    )
    fortianalyzer = @(
        [ordered]@{ branch = '8.0'; ga = '2026-04-21'; eoes = '2029-04-21'; eos = '2030-10-21'; extended = $false; note = 'Feature Branch ล่าสุด รองรับการจัดการ Log จาก FortiOS 8.0' },
        [ordered]@{ branch = '7.6'; ga = '2024-07-29'; eoes = '2028-07-29'; eos = '2030-01-29'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (Extended Lifecycle Branch)' },
        [ordered]@{ branch = '7.4'; ga = '2023-05-15'; eoes = '2027-05-15'; eos = '2028-11-15'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (Extended Lifecycle Branch)' },
        [ordered]@{ branch = '7.2'; ga = '2022-04-11'; eoes = '2025-04-11'; eos = '2026-10-11'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — แนะนำอัปเกรดเป็น 7.4 หรือ 7.6' },
        [ordered]@{ branch = '7.0'; ga = '2021-04-22'; eoes = '2024-04-22'; eos = '2025-10-22'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — ไม่มีการออกแพตช์แก้ CVE ใหม่อีกต่อไป' },
        [ordered]@{ branch = '6.4'; ga = '2020-04-14'; eoes = '2023-04-14'; eos = '2024-10-14'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — รุ่นเก่า (Legacy Branch)' }
    )
    fortimanager = @(
        [ordered]@{ branch = '8.0'; ga = '2026-04-21'; eoes = '2029-04-21'; eos = '2030-10-21'; extended = $false; note = 'Feature Branch ล่าสุด รองรับการบริหารจัดการ FortiGate 8.0' },
        [ordered]@{ branch = '7.6'; ga = '2024-07-29'; eoes = '2028-07-29'; eos = '2030-01-29'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (Extended Lifecycle Branch)' },
        [ordered]@{ branch = '7.4'; ga = '2023-05-15'; eoes = '2027-05-15'; eos = '2028-11-15'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (Extended Lifecycle Branch)' },
        [ordered]@{ branch = '7.2'; ga = '2022-04-11'; eoes = '2025-04-11'; eos = '2026-10-11'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — แนะนำอัปเกรดเป็น 7.4 หรือ 7.6' },
        [ordered]@{ branch = '7.0'; ga = '2021-04-22'; eoes = '2024-04-22'; eos = '2025-10-22'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — ไม่มีการออกแพตช์แก้ CVE ใหม่อีกต่อไป' },
        [ordered]@{ branch = '6.4'; ga = '2020-04-14'; eoes = '2023-04-14'; eos = '2024-10-14'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — รุ่นเก่า (Legacy Branch)' }
    )
    fortiproxy = @(
        [ordered]@{ branch = '7.6'; ga = '2024-09-27'; eoes = '2028-07-25'; eos = '2030-01-25'; extended = $true;  note = 'สายพัฒนาหลักปัจจุบัน ขยายอายุซัพพอร์ตตามแนวทางเดียวกับ FortiOS 7.6' },
        [ordered]@{ branch = '7.4'; ga = '2023-07-21'; eoes = '2027-05-11'; eos = '2028-11-11'; extended = $true;  note = 'ขยายเวลาซัพพอร์ตเพิ่ม 1 ปี (Extended Lifecycle Branch)' },
        [ordered]@{ branch = '7.2'; ga = '2022-09-19'; eoes = '2025-03-31'; eos = '2026-09-30'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — แนะนำอัปเกรดเป็น 7.4 หรือ 7.6' },
        [ordered]@{ branch = '7.0'; ga = '2021-08-23'; eoes = '2024-03-30'; eos = '2025-09-30'; extended = $false; note = 'สิ้นสุดการสนับสนุน (EOS) แล้ว — ไม่มีการออกแพตช์แก้ CVE ใหม่อีกต่อไป' }
    )
}

if (-not $Offline -and -not (Check-Stop)) {
    try {
        $resp = Invoke-WebRequest -Uri 'https://endoflife.date/api/v1/products/fortios/' -Headers $headers -UseBasicParsing -TimeoutSec 20
        if ($resp.StatusCode -eq 200) {
            $eolJson = $resp.Content | ConvertFrom-Json
            [IO.File]::WriteAllText((Join-Path $cache 'endoflife_fortios.json'), $resp.Content, (New-Object Text.UTF8Encoding $false))
            $apiReleases = $eolJson.result.releases
            foreach ($rel in $apiReleases) {
                $bName = "$($rel.name)"
                $gaDate = "$($rel.releaseDate)"
                $eoesDate = "$($rel.eoasFrom)"
                $eosDate = "$($rel.eolFrom)"
                if ($bName -match '^\d+\.\d+$' -and $eosDate -match '^\d{4}-\d{2}-\d{2}$') {
                    $existing = $sw.fortigate | Where-Object { $_.branch -eq $bName } | Select-Object -First 1
                    if ($existing) {
                        if ($gaDate -match '^\d{4}-\d{2}-\d{2}$') { $existing.ga = $gaDate }
                        if ($eoesDate -match '^\d{4}-\d{2}-\d{2}$') { $existing.eoes = $eoesDate }
                        $existing.eos = $eosDate
                        Write-Host "  Updated FortiOS $bName -> GA: $($existing.ga) | EOES: $($existing.eoes) | EOS: $($existing.eos)" -ForegroundColor Green
                    } elseif ([double]$bName -ge 6.2) {
                        $sw.fortigate += [ordered]@{
                            branch   = $bName
                            ga       = $gaDate
                            eoes     = $eoesDate
                            eos      = $eosDate
                            extended = $false
                            note     = 'อัปเดตข้อมูลอัตโนมัติจาก endoflife.date API'
                        }
                        Write-Host "  Added new FortiOS branch $bName from API" -ForegroundColor Green
                    }
                }
            }
        }
    } catch {
        Write-Host "  [WARN] Could not reach endoflife.date API ($($_.Exception.Message)). Using cached/verified milestones." -ForegroundColor Yellow
    }
}

if (-not (Check-Stop)) {
    Write-Host "[2/3] Syncing local firmware versions & release dates from cache..." -ForegroundColor Cyan
    $datesFile = Join-Path $cache 'dates.json'
    if (Test-Path $datesFile) {
        try {
            $rawDates = Get-Content $datesFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in @('fortigate','fortianalyzer','fortimanager','fortiproxy')) {
                $pDates = $rawDates.$k
                if ($pDates) {
                    foreach ($item in $sw[$k]) {
                        $v0 = "$($item.branch).0"
                        if ($pDates.$v0 -and $pDates.$v0 -match '^\d{4}-\d{2}-\d{2}$') {
                            $item.ga = "$($pDates.$v0)"
                        }
                    }
                }
            }
            Write-Host "  Synced .0 GA dates with local documentation cache." -ForegroundColor Green
        } catch {}
    }
}

Write-Host "[3/3] Compiling Hardware Appliance EOO / LSED / EOS database..." -ForegroundColor Cyan

# Hardware Appliance Lifecycle Database (Official Fortinet Product Life Cycle milestones)
$hw = [ordered]@{
    fortigate = @(
        # D-Series (End of Support)
        [ordered]@{ model = 'FortiGate 60D / 60D-POE / 61D';     series = 'D-Series'; tier = 'Entry / Branch';      eoo = '2018-09-23'; lsed = '2022-09-23'; eos = '2023-09-23'; maxOs = '6.0';     rep = 'FortiGate 60F / 70G' },
        [ordered]@{ model = 'FortiGate 90D / 90D-POE';           series = 'D-Series'; tier = 'Entry / Branch';      eoo = '2017-10-09'; lsed = '2021-10-09'; eos = '2022-10-09'; maxOs = '6.0';     rep = 'FortiGate 80F / 90G' },
        [ordered]@{ model = 'FortiGate 100D';                    series = 'D-Series'; tier = 'Mid-Range';           eoo = '2018-07-26'; lsed = '2022-07-26'; eos = '2023-07-26'; maxOs = '6.2';     rep = 'FortiGate 100F / 120G' },
        [ordered]@{ model = 'FortiGate 200D / 200D-POE';         series = 'D-Series'; tier = 'Mid-Range';           eoo = '2018-05-22'; lsed = '2022-05-22'; eos = '2023-05-22'; maxOs = '6.0';     rep = 'FortiGate 200F / 200G' },
        [ordered]@{ model = 'FortiGate 300D';                    series = 'D-Series'; tier = 'Mid-Range';           eoo = '2018-10-11'; lsed = '2022-10-11'; eos = '2023-10-11'; maxOs = '6.4';     rep = 'FortiGate 400F' },
        [ordered]@{ model = 'FortiGate 500D';                    series = 'D-Series'; tier = 'Mid-Range';           eoo = '2018-05-08'; lsed = '2022-05-08'; eos = '2023-05-08'; maxOs = '6.4';     rep = 'FortiGate 600F' },
        [ordered]@{ model = 'FortiGate 800D';                    series = 'D-Series'; tier = 'Enterprise';          eoo = '2023-04-16'; lsed = '2027-04-16'; eos = '2028-04-16'; maxOs = '7.0';     rep = 'FortiGate 900G' },
        [ordered]@{ model = 'FortiGate 900D';                    series = 'D-Series'; tier = 'Enterprise';          eoo = '2023-04-16'; lsed = '2027-04-16'; eos = '2028-04-16'; maxOs = '7.0';     rep = 'FortiGate 900G' },
        [ordered]@{ model = 'FortiGate 1000D';                   series = 'D-Series'; tier = 'Enterprise';          eoo = '2023-04-16'; lsed = '2027-04-17'; eos = '2028-04-16'; maxOs = '7.0';     rep = 'FortiGate 1000F' },
        [ordered]@{ model = 'FortiGate 1500D';                   series = 'D-Series'; tier = 'Data Center';         eoo = '2021-12-31'; lsed = '2025-12-31'; eos = '2026-12-31'; maxOs = '7.2';     rep = 'FortiGate 1800F' },

        # E-Series (Many EOS in 2025-2026, some approaching EOS)
        [ordered]@{ model = 'FortiGate 30E / FortiWiFi 30E';     series = 'E-Series'; tier = 'Entry / Branch';      eoo = '2022-03-31'; lsed = '2026-03-31'; eos = '2027-03-31'; maxOs = '6.2';     rep = 'FortiGate 40F / 50G' },
        [ordered]@{ model = 'FortiGate 50E / 51E / FortiWiFi';   series = 'E-Series'; tier = 'Entry / Branch';      eoo = '2022-03-31'; lsed = '2026-03-31'; eos = '2027-03-31'; maxOs = '6.2';     rep = 'FortiGate 60F / 70G' },
        [ordered]@{ model = 'FortiGate 60E / 61E / 60E-POE';     series = 'E-Series'; tier = 'Entry / Branch';      eoo = '2021-12-29'; lsed = '2025-12-29'; eos = '2026-12-29'; maxOs = '7.4';     rep = 'FortiGate 60F / 70F / 70G' },
        [ordered]@{ model = 'FortiGate 80E / 81E / 80E-POE';     series = 'E-Series'; tier = 'Entry / Branch';      eoo = '2021-08-17'; lsed = '2025-08-17'; eos = '2026-08-17'; maxOs = '7.4';     rep = 'FortiGate 80F / 90G' },
        [ordered]@{ model = 'FortiGate 90E / 91E';               series = 'E-Series'; tier = 'Entry / Branch';      eoo = '2020-04-15'; lsed = '2024-04-15'; eos = '2025-04-15'; maxOs = '6.2';     rep = 'FortiGate 80F / 90G' },
        [ordered]@{ model = 'FortiGate 100E / 101E / 100EF';     series = 'E-Series'; tier = 'Mid-Range';           eoo = '2021-08-17'; lsed = '2025-08-17'; eos = '2026-08-17'; maxOs = '7.4';     rep = 'FortiGate 100F / 120G' },
        [ordered]@{ model = 'FortiGate 200E / 201E';             series = 'E-Series'; tier = 'Mid-Range';           eoo = '2025-10-13'; lsed = '2029-10-13'; eos = '2030-10-13'; maxOs = '7.4';     rep = 'FortiGate 200F / 200G' },
        [ordered]@{ model = 'FortiGate 300E / 301E';             series = 'E-Series'; tier = 'Mid-Range';           eoo = '2021-07-15'; lsed = '2025-07-15'; eos = '2026-07-15'; maxOs = '7.4';     rep = 'FortiGate 400F' },
        [ordered]@{ model = 'FortiGate 400E / 401E';             series = 'E-Series'; tier = 'Mid-Range';           eoo = '2025-10-13'; lsed = '2029-10-13'; eos = '2030-10-13'; maxOs = '7.6+';    rep = 'FortiGate 400F' },
        [ordered]@{ model = 'FortiGate 500E / 501E';             series = 'E-Series'; tier = 'Mid-Range';           eoo = '2021-07-15'; lsed = '2025-07-15'; eos = '2026-07-15'; maxOs = '7.4';     rep = 'FortiGate 600F' },
        [ordered]@{ model = 'FortiGate 600E / 601E';             series = 'E-Series'; tier = 'Enterprise';          eoo = '2021-07-15'; lsed = '2025-07-15'; eos = '2026-07-15'; maxOs = '7.6+';    rep = 'FortiGate 600F' },
        [ordered]@{ model = 'FortiGate 1100E / 1101E';           series = 'E-Series'; tier = 'Enterprise';          eoo = '2026-09-13'; lsed = '2030-09-13'; eos = '2031-09-13'; maxOs = '7.6+';    rep = 'FortiGate 1000F' },
        [ordered]@{ model = 'FortiGate 2200E / 2201E';           series = 'E-Series'; tier = 'Data Center';         eoo = '2025-10-13'; lsed = '2029-10-13'; eos = '2030-10-13'; maxOs = '7.6+';    rep = 'FortiGate 2600F' },
        [ordered]@{ model = 'FortiGate 3300E / 3301E';           series = 'E-Series'; tier = 'Data Center';         eoo = '2025-10-13'; lsed = '2029-10-13'; eos = '2030-10-13'; maxOs = '7.6+';    rep = 'FortiGate 3500F' },

        # F-Series & G-Series
        [ordered]@{ model = 'FortiGate 40F / FortiWiFi 40F';     series = 'F-Series'; tier = 'Entry / Branch';      eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'FortiGate 50G' },
        [ordered]@{ model = 'FortiGate 60F / 61F';               series = 'F-Series'; tier = 'Entry / Branch';      eoo = '2027-01-13'; lsed = '2031-01-13'; eos = '2032-01-13'; maxOs = '7.6';     rep = 'FortiGate 70F / 70G' },
        [ordered]@{ model = 'FortiGate 70F / 71F';               series = 'F-Series'; tier = 'Entry / Branch';      eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'FortiGate 70G' },
        [ordered]@{ model = 'FortiGate 80F / 81F / 80F-POE';     series = 'F-Series'; tier = 'Entry / Branch';      eoo = '2026-05-17'; lsed = '2030-05-17'; eos = '2031-05-17'; maxOs = '8.0+';    rep = 'FortiGate 90G / 91G' },
        [ordered]@{ model = 'FortiGate 100F / 101F';             series = 'F-Series'; tier = 'Mid-Range';           eoo = '2026-04-16'; lsed = '2030-04-16'; eos = '2031-04-16'; maxOs = '8.0+';    rep = 'FortiGate 120G / 121G' },
        [ordered]@{ model = 'FortiGate 200F / 201F';             series = 'F-Series'; tier = 'Mid-Range';           eoo = '2026-03-01'; lsed = '2030-03-01'; eos = '2031-03-01'; maxOs = '8.0+';    rep = 'FortiGate 200G / 201G' },
        [ordered]@{ model = 'FortiGate 400F / 401F';             series = 'F-Series'; tier = 'Mid-Range';           eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiGate 600F / 601F';             series = 'F-Series'; tier = 'Enterprise';          eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiGate 1000F / 1001F';           series = 'F-Series'; tier = 'Enterprise';          eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiGate 1800F / 1801F';           series = 'F-Series'; tier = 'Data Center';         eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiGate 50G / 70G / 90G / 120G';  series = 'G-Series'; tier = 'Next-Gen Branch/Mid'; eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' },
        [ordered]@{ model = 'FortiGate 200G / 900G';             series = 'G-Series'; tier = 'Next-Gen Enterprise'; eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' }
    )
    fortianalyzer = @(
        [ordered]@{ model = 'FortiAnalyzer 200D / 300D';         series = 'D-Series'; tier = 'Branch / Mid';        eoo = '2018-05-01'; lsed = '2022-05-01'; eos = '2023-05-01'; maxOs = '6.0';     rep = 'FortiAnalyzer 150G / 300G' },
        [ordered]@{ model = 'FortiAnalyzer 400E';                series = 'E-Series'; tier = 'Mid-Range';           eoo = '2021-07-14'; lsed = '2025-07-14'; eos = '2026-07-14'; maxOs = '7.4';     rep = 'FortiAnalyzer 300G' },
        [ordered]@{ model = 'FortiAnalyzer 1000E';               series = 'E-Series'; tier = 'Enterprise';          eoo = '2020-03-22'; lsed = '2024-03-22'; eos = '2025-03-22'; maxOs = '7.2';     rep = 'FortiAnalyzer 1000G' },
        [ordered]@{ model = 'FortiAnalyzer 2000E';               series = 'E-Series'; tier = 'Enterprise';          eoo = '2021-07-03'; lsed = '2025-07-03'; eos = '2026-07-03'; maxOs = '7.4';     rep = 'FortiAnalyzer 3100G' },
        [ordered]@{ model = 'FortiAnalyzer 3000E';               series = 'E-Series'; tier = 'Data Center';         eoo = '2020-11-02'; lsed = '2024-11-02'; eos = '2025-11-02'; maxOs = '7.2';     rep = 'FortiAnalyzer 3100G / 3700G' },
        [ordered]@{ model = 'FortiAnalyzer 200F';                series = 'F-Series'; tier = 'Entry / Branch';      eoo = '2021-07-01'; lsed = '2025-07-01'; eos = '2026-07-01'; maxOs = '7.4';     rep = 'FortiAnalyzer 150G' },
        [ordered]@{ model = 'FortiAnalyzer 300F';                series = 'F-Series'; tier = 'Mid-Range';           eoo = '2021-07-01'; lsed = '2025-07-01'; eos = '2026-07-01'; maxOs = '7.4';     rep = 'FortiAnalyzer 300G' },
        [ordered]@{ model = 'FortiAnalyzer 800F';                series = 'F-Series'; tier = 'Mid-Range';           eoo = '2021-12-30'; lsed = '2025-12-30'; eos = '2026-12-30'; maxOs = '7.6';     rep = 'FortiAnalyzer 1000G' },
        [ordered]@{ model = 'FortiAnalyzer 1000F';               series = 'F-Series'; tier = 'Enterprise';          eoo = '2024-02-29'; lsed = '2028-02-29'; eos = '2029-03-01'; maxOs = '7.6+';    rep = 'FortiAnalyzer 1000G' },
        [ordered]@{ model = 'FortiAnalyzer 3000F';               series = 'F-Series'; tier = 'Data Center';         eoo = '2022-04-04'; lsed = '2026-04-04'; eos = '2027-04-04'; maxOs = '7.6';     rep = 'FortiAnalyzer 3100G' },
        [ordered]@{ model = 'FortiAnalyzer 150G / 300G / 1000G'; series = 'G-Series'; tier = 'Current Generation';  eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' },
        [ordered]@{ model = 'FortiAnalyzer 3100G / 3700G';       series = 'G-Series'; tier = 'Current Data Center'; eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' }
    )
    fortimanager = @(
        [ordered]@{ model = 'FortiManager 200D / 300D';          series = 'D-Series'; tier = 'Branch / Mid';        eoo = '2018-05-01'; lsed = '2022-05-01'; eos = '2023-05-01'; maxOs = '6.0';     rep = 'FortiManager 200G / 400G' },
        [ordered]@{ model = 'FortiManager 300E';                 series = 'E-Series'; tier = 'Mid-Range';           eoo = '2020-08-03'; lsed = '2024-08-03'; eos = '2025-08-03'; maxOs = '7.0';     rep = 'FortiManager 400G' },
        [ordered]@{ model = 'FortiManager 400E';                 series = 'E-Series'; tier = 'Mid-Range';           eoo = '2019-07-30'; lsed = '2023-07-30'; eos = '2024-07-30'; maxOs = '7.0';     rep = 'FortiManager 400G' },
        [ordered]@{ model = 'FortiManager 2000E';                series = 'E-Series'; tier = 'Enterprise';          eoo = '2022-03-23'; lsed = '2026-03-23'; eos = '2027-03-23'; maxOs = '7.4';     rep = 'FortiManager 1000G / 3100G' },
        [ordered]@{ model = 'FortiManager 3000E';                series = 'E-Series'; tier = 'Data Center';         eoo = '2020-03-22'; lsed = '2024-03-22'; eos = '2025-03-22'; maxOs = '7.2';     rep = 'FortiManager 3100G' },
        [ordered]@{ model = 'FortiManager 200F';                 series = 'F-Series'; tier = 'Entry / Branch';      eoo = '2021-07-01'; lsed = '2025-07-01'; eos = '2026-07-01'; maxOs = '7.4';     rep = 'FortiManager 200G' },
        [ordered]@{ model = 'FortiManager 300F';                 series = 'F-Series'; tier = 'Mid-Range';           eoo = '2021-12-30'; lsed = '2025-12-30'; eos = '2026-12-30'; maxOs = '7.6';     rep = 'FortiManager 400G' },
        [ordered]@{ model = 'FortiManager 1000F';                series = 'F-Series'; tier = 'Enterprise';          eoo = '2024-02-29'; lsed = '2028-02-29'; eos = '2029-03-01'; maxOs = '7.6+';    rep = 'FortiManager 1000G' },
        [ordered]@{ model = 'FortiManager 3000F';                series = 'F-Series'; tier = 'Data Center';         eoo = '2021-07-01'; lsed = '2025-07-01'; eos = '2026-07-01'; maxOs = '7.4';     rep = 'FortiManager 3100G' },
        [ordered]@{ model = 'FortiManager 3000G';                series = 'G-Series'; tier = 'Data Center';         eoo = '2024-08-30'; lsed = '2028-08-30'; eos = '2029-08-30'; maxOs = '8.0+';    rep = 'FortiManager 3100G' },
        [ordered]@{ model = 'FortiManager 200G / 400G / 1000G';  series = 'G-Series'; tier = 'Current Generation';  eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' },
        [ordered]@{ model = 'FortiManager 3100G / 3700G';        series = 'G-Series'; tier = 'Current Data Center'; eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '8.0+';    rep = 'รุ่นใหม่ล่าสุด (Latest Gen)' }
    )
    fortiproxy = @(
        [ordered]@{ model = 'FortiProxy 400E';                   series = 'E-Series'; tier = 'Mid-Range SWG';       eoo = '2023-09-03'; lsed = '2027-09-03'; eos = '2028-09-03'; maxOs = '7.4';     rep = 'FortiProxy 400G' },
        [ordered]@{ model = 'FortiProxy 2000E';                  series = 'E-Series'; tier = 'Enterprise SWG';      eoo = '2023-10-02'; lsed = '2027-10-02'; eos = '2028-10-02'; maxOs = '7.4';     rep = 'FortiProxy 2000G' },
        [ordered]@{ model = 'FortiProxy 4000E';                  series = 'E-Series'; tier = 'Data Center SWG';     eoo = '2023-09-03'; lsed = '2027-09-03'; eos = '2028-09-03'; maxOs = '7.4';     rep = 'FortiProxy 4000G' },
        [ordered]@{ model = 'FortiProxy 400G';                   series = 'G-Series'; tier = 'Current Mid-Range';   eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '7.6+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiProxy 2000G';                  series = 'G-Series'; tier = 'Current Enterprise';  eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '7.6+';    rep = 'รุ่นปัจจุบัน (Active)' },
        [ordered]@{ model = 'FortiProxy 4000G';                  series = 'G-Series'; tier = 'Current Data Center'; eoo = 'Active';     lsed = 'Active';     eos = 'Active';     maxOs = '7.6+';    rep = 'รุ่นปัจจุบัน (Active)' }
    )
}

$out = [ordered]@{
    generated    = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    generatedIso = (Get-Date).ToUniversalTime().ToString('o')
    source       = 'Fortinet Product Life Cycle & endoflife.date API v1'
    software     = $sw
    hardware     = $hw
}

$json = $out | ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText((Join-Path $here 'lifecycle-data.js'), "window.LIFECYCLE_DB = $json;", (New-Object Text.UTF8Encoding $false))

Write-Host "SUCCESS: Updated lifecycle-data.js successfully!" -ForegroundColor Green
