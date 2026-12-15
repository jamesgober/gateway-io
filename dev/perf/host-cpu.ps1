# Host CPU every 5 s, appended to a CSV: unix time, whole machine %, and the
# WSL VM's share of the machine % (0 while the VM isn't running). Writes the
# header only to a new file. Stops at the stop file or after -Hours.
#
# Usage: host-cpu.ps1 -Out <csv> -Stop <stop file> [-Hours 24]
param([string]$Out, [string]$Stop, [int]$Hours = 24)
$n = [Environment]::ProcessorCount
$end = (Get-Date).AddHours($Hours)
if (-not (Test-Path $Out)) { "t,total_pct,vm_pct" | Out-File -FilePath $Out -Encoding ascii }
while ((Get-Date) -lt $end -and -not (Test-Path $Stop)) {
  try {
    $vm = 0.0
    try {
      $c = Get-Counter '\Processor(_Total)\% Processor Time','\Process(vmmemwsl)\% Processor Time' -SampleInterval 5 -MaxSamples 1 -ErrorAction Stop
      $vm = ($c.CounterSamples | Where-Object { $_.Path -like '*vmmemwsl*' }).CookedValue / $n
    } catch {
      # No VM process: WSL is stopped, so the machine's CPU is all outside it.
      $c = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 5 -MaxSamples 1 -ErrorAction Stop
    }
    $tot = ($c.CounterSamples | Where-Object { $_.Path -like '*processor(_total)*' }).CookedValue
    $t = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    "{0},{1:N1},{2:N1}" -f $t, $tot, $vm | Out-File -FilePath $Out -Append -Encoding ascii
  } catch { Start-Sleep -Seconds 5 }
}
