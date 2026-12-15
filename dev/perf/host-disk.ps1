# The host's C: drive (physical disk 0, which holds the WSL VM's disk)
# every 5 s, appended to a CSV: unix time, mean write latency in ms, write
# MB/s and idle %, each over the 5 s. Writes the header only to a new file.
# Stops at the stop file or after -Hours.
#
# Usage: host-disk.ps1 -Out <csv> -Stop <stop file> [-Hours 24]
param([string]$Out, [string]$Stop, [int]$Hours = 24)
$end = (Get-Date).AddHours($Hours)
$names = '\PhysicalDisk(0 c:)\Avg. Disk sec/Write', '\PhysicalDisk(0 c:)\Disk Write Bytes/sec', '\PhysicalDisk(0 c:)\% Idle Time'
if (-not (Test-Path $Out)) { "t,write_ms,write_mbps,idle_pct" | Out-File -FilePath $Out -Encoding ascii }
while ((Get-Date) -lt $end -and -not (Test-Path $Stop)) {
  try {
    $s = (Get-Counter -Counter $names -SampleInterval 5 -MaxSamples 1 -ErrorAction Stop).CounterSamples
    $t = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    "{0},{1:F2},{2:F1},{3:F1}" -f $t, ($s[0].CookedValue * 1000), ($s[1].CookedValue / 1MB), [Math]::Min(100, $s[2].CookedValue) | Out-File -FilePath $Out -Append -Encoding ascii
  } catch { Start-Sleep -Seconds 5 }
}
