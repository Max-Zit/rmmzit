package agent

import (
	"context"
	"strings"
	"time"
)

// blockedScript counts the programs of the agent that code integrity (Smart
// App Control, App Control for Business) or AppLocker refused since a time.
const blockedScript = `$ErrorActionPreference = 'SilentlyContinue'
$w = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UTF8Encoding $false))
$since = [DateTime]::Parse('@SINCE@', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
$n = 0
$until = (Get-Date).AddMinutes(1)
foreach ($f in @(
  @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077; StartTime = $since; EndTime = $until },
  @{ LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'; Id = 8004; StartTime = $since; EndTime = $until },
  @{ LogName = 'Microsoft-Windows-AppLocker/MSI and Script'; Id = 8007; StartTime = $since; EndTime = $until })) {
  $n += @(Get-WinEvent -FilterHashtable $f -MaxEvents 500 | Where-Object { $_.Message -match 'rmmzit' -or $_.ToXml() -match 'rmmzit' }).Count
}
$w.Write((ConvertTo-Json -InputObject @{ blocked = $n } -Compress)); $w.Flush()
`

// updateBlocked reports whether Windows refused to run a program of the
// agent since the update began.
func updateBlocked(since time.Time) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out struct {
		Blocked int `json:"blocked"`
	}
	script := strings.ReplaceAll(blockedScript, "@SINCE@", since.UTC().Format(time.RFC3339))
	return runPatchScript(ctx, script, &out) == nil && out.Blocked > 0
}
