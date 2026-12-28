$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$p = $env:RMMZIT_AD | ConvertFrom-Json
$pw = $env:RMMZIT_AD_PW
$env:RMMZIT_AD_PW = $null
function Write-Answer($o) { [Console]::Out.Write((ConvertTo-Json -InputObject $o -Depth 5 -Compress)) }
function Stop-With($code, $detail) { Write-Answer @{ error = $code; detail = [string]$detail }; exit 0 }
trap { Stop-With "$_" ("line " + $_.InvocationInfo.ScriptLineNumber) }
function Get-Entry($dn) { New-Object DirectoryServices.DirectoryEntry('LDAP://localhost/' + $dn.Replace('/', '\/')) }
$base = [string](New-Object DirectoryServices.DirectoryEntry('LDAP://localhost/RootDSE')).Properties['defaultNamingContext'].Value
$domain = Get-Entry $base

function Search-AD($filter, $props, $max) {
  $s = New-Object DirectoryServices.DirectorySearcher($domain, $filter, [string[]]$props)
  $s.SizeLimit = $max
  if ($max -gt 900) { $s.SizeLimit = 0; $s.PageSize = 500 }
  $r = $s.FindAll()
  try { $r | Select-Object -First $max } finally { $r.Dispose() }
}
function Get-Value($r, $name) { if ($r.Properties[$name].Count) { , $r.Properties[$name][0] } } # the comma keeps a byte[] in one piece

# Groups whose members can take over the domain. The well-known ones by SID,
# the others by name.
$builtin = 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552', 'S-1-5-32-557', 'S-1-5-32-578', 'S-1-5-9'
$rids = 498, 500, 501, 502, 512, 516, 517, 518, 519, 520, 521, 526, 527
$extra = @{}
# Accounts and groups with rights of their own over the domain (for example
# the account of Entra Connect, which may read all password hashes).
foreach ($h in $base, "CN=AdminSDHolder,CN=System,$base", "OU=Domain Controllers,$base") {
  $acl = (Get-Entry $h).psbase.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
  foreach ($a in $acl) {
    if ($a.AccessControlType -ne 'Allow') { continue }
    $r = [int]$a.ActiveDirectoryRights; $t = $a.ObjectType.ToString()
    $full = ($r -band 983551) -eq 983551 -or ($r -band 786432)
    $repl = ($r -band 256) -and ($t -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' -or $t -eq [Guid]::Empty.ToString())
    # Changing group members, resetting passwords or writing every property
    # leads to the domain administrators too.
    $all = [Guid]::Empty.ToString()
    $write = ($r -band 32) -and ($t -eq $all -or $t -eq 'bf9679c0-0de6-11d0-a285-00aa003049e2')
    $reset = ($r -band 256) -and ($t -eq '00299570-246d-11d0-a768-00aa006e0529')
    if ($full -or $repl -or $write -or $reset) { $extra[$a.IdentityReference.Value] = $true }
  }
}
$names = 'DnsAdmins', 'Organization Management', 'Exchange Trusted Subsystem', 'Exchange Windows Permissions', 'Hygiene Management', 'ADSyncAdmins'
$f = '(&(objectCategory=group)(|' + (($names | ForEach-Object { "(sAMAccountName=$_)" }) -join '') + '))'
foreach ($g in (Search-AD $f @('objectSid') 50)) {
  $extra[(New-Object Security.Principal.SecurityIdentifier([byte[]](Get-Value $g 'objectsid'), 0)).Value] = $true
}
# Why an account or group is administrative ('' when it is not).
function Get-Why($e) {
  $e.RefreshCache([string[]]('tokenGroups', 'objectSid', 'adminCount', 'isCriticalSystemObject', 'servicePrincipalName', 'objectClass', 'sAMAccountName'))
  if ($e.Properties['adminCount'].Value -eq 1) { return 'adminCount' }
  if ($e.Properties['isCriticalSystemObject'].Value -eq $true) { return 'built-in' }
  if ($e.Properties['servicePrincipalName'].Count) { return 'service account' }
  if ([string]$e.Properties['sAMAccountName'].Value -match '^(MSOL|AAD)_') { return 'service account' }
  $class = @($e.Properties['objectClass'])
  if ($class -contains 'computer' -or $class -contains 'msDS-GroupManagedServiceAccount' -or $class -contains 'msDS-ManagedServiceAccount') { return 'service account' }
  $sids = @($e.Properties['tokenGroups']) + , $e.Properties['objectSid'].Value
  foreach ($b in $sids) {
    $sid = New-Object Security.Principal.SecurityIdentifier([byte[]]$b, 0)
    $v = $sid.Value
    if ($builtin -contains $v -or $extra.ContainsKey($v)) { return 'administrative group' }
    if ($v -like 'S-1-5-21-*' -and $rids -contains [int64]($v.Substring($v.LastIndexOf('-') + 1))) { return 'administrative group' }
  }
  return ''
}

$props = 'objectGUID', 'distinguishedName', 'sAMAccountName', 'userPrincipalName', 'displayName', 'mail', 'userAccountControl', 'msDS-User-Account-Control-Computed', 'lastLogonTimestamp', 'memberOf'
function Get-Name($dn) { if ($dn -match '^CN=((?:\\.|[^,\\])+)') { $Matches[1] -replace '\\(.)', '$1' } else { $dn } }
function Get-Parent($dn) { $dn -replace '^(?:\\.|[^,\\])+,', '' }
function Format-User($r) {
  $dn = [string](Get-Value $r 'distinguishedname')
  $why = 'cannot be checked'
  try { $why = Get-Why (Get-Entry $dn) } catch { }
  $last = $null
  $t = Get-Value $r 'lastlogontimestamp'
  if ($t -gt 0) { $last = [DateTime]::FromFileTimeUtc([int64]$t).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
  [ordered]@{
    guid             = (New-Object Guid(, [byte[]](Get-Value $r 'objectguid'))).ToString()
    sam_account_name = [string](Get-Value $r 'samaccountname'); upn = [string](Get-Value $r 'userprincipalname')
    display_name     = [string](Get-Value $r 'displayname'); mail = [string](Get-Value $r 'mail')
    enabled          = -not ([int](Get-Value $r 'useraccountcontrol') -band 2)
    locked           = [bool]([int](Get-Value $r 'msds-user-account-control-computed') -band 16)
    last_logon       = $last; ou = Get-Parent $dn
    groups           = @(@($r.Properties['memberof']) | Where-Object { $_ } | ForEach-Object { Get-Name $_ } | Sort-Object | Select-Object -First 500)
    privileged       = [bool]$why; why = $why
  }
}
function Find-ByGuid($guid) {
  $hex = ([Guid]$guid).ToByteArray() | ForEach-Object { '\' + $_.ToString('x2') }
  Search-AD ('(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368)(objectGUID=' + ($hex -join '') + '))') $props 1
}
function Get-OU($dn) {
  $dc = ',' + $base
  if (-not $dn.EndsWith($dc, 'OrdinalIgnoreCase')) { Stop-With 'ou' $dn }
  try { $o = Get-Entry $dn; $o.RefreshCache() } catch { Stop-With 'ou' $dn }
  # The name as the directory writes it: $dn may spell it in another way.
  $isOU = $o.psbase.SchemaClassName -eq 'organizationalUnit' -and [string]$o.Properties['distinguishedName'].Value -notmatch '^OU=Domain Controllers,DC='
  if (-not $isOU -and $dn -ne ('CN=Users,' + $base)) { Stop-With 'ou' $dn }
  $o
}

if ($p.action -eq 'find') {
  $list = @(Search-AD $p.filter $props ($p.max_users + 1))
  $users = @($list | Select-Object -First $p.max_users | ForEach-Object { Format-User $_ })
  Write-Answer @{ domain = $base; users = $users; more = ($list.Count -gt $p.max_users) }
  exit 0
}
if ($p.action -eq 'ous') {
  $ous = @(Search-AD '(objectClass=organizationalUnit)' @('distinguishedName') $p.max_ous | ForEach-Object { [string](Get-Value $_ 'distinguishedname') } |
      Where-Object { $_ -notmatch '^OU=Domain Controllers,DC=' })
  $ous = @('CN=Users,' + $base) + $ous
  $list = @($ous | ForEach-Object {
      $path = @(); $d = $_
      while ($d -and $d -ne $base) { if ($d -match '^(?:OU|CN)=((?:\\.|[^,\\])+)') { $path = @($Matches[1] -replace '\\(.)', '$1') + $path }; $d = Get-Parent $d }
      [ordered]@{ name = ($path -join ' / '); dn = $_ }
    } | Sort-Object { $_.name })
  Write-Answer @{ domain = $base; ous = $list }
  exit 0
}

# check_create does all the checks of create and changes nothing.
if ($p.action -eq 'create' -or $p.action -eq 'check_create') {
  $ou = Get-OU $p.ou
  $q = { param($v) ($v.ToCharArray() | ForEach-Object { if ('*()\'.Contains($_)) { '\' + ([int]$_).ToString('x2') } else { $_ } }) -join '' }
  if (@(Search-AD ('(|(sAMAccountName=' + (& $q $p.sam) + ')(userPrincipalName=' + (& $q $p.upn) + '))') @('distinguishedName') 1).Count) { Stop-With 'exists' $p.sam }
  $groups = @()
  foreach ($g in @($p.groups | Where-Object { $_ })) {
    $r = @(Search-AD ('(&(objectCategory=group)(sAMAccountName=' + (& $q $g) + '))') @('distinguishedName') 1)
    if (-not $r.Count) { Stop-With 'nogroup' $g }
    $ge = Get-Entry ([string](Get-Value $r[0] 'distinguishedname'))
    if (Get-Why $ge) { Stop-With 'admingroup' $g }
    $groups += [pscustomobject]@{ name = $g; dn = [string](Get-Value $r[0] 'distinguishedname') }
  }
  if ($p.action -eq 'check_create') {
    # The groups of the account to copy, with the reason why one is left out.
    $copy = @()
    if ($p.guid) {
      $r = Find-ByGuid $p.guid
      if (-not $r) { Stop-With 'notfound' '' }
      $why = Get-Why (Get-Entry ([string](Get-Value $r 'distinguishedname')))
      if ($why) { Stop-With 'copyadmin' $why }
      foreach ($g in @(@($r.Properties['memberof']) | Where-Object { $_ })) {
        $sam = Get-Name $g; $why = 'cannot be checked'
        try { $ge = Get-Entry $g; $why = Get-Why $ge; $sam = [string]$ge.Properties['sAMAccountName'].Value } catch { }
        $copy += [ordered]@{ name = $sam; why = $why }
      }
    }
    Write-Answer @{ domain = $base; groups = $copy }
    exit 0
  }
  $name = (([string]$p.given_name + ' ' + [string]$p.surname).Trim())
  $cn = $name -replace '([,\\#+<>;"=/])', '\$1'
  $u = $ou.psbase.Children.Add('CN=' + $cn, 'user')
  $u.Properties['sAMAccountName'].Value = $p.sam
  $u.Properties['userPrincipalName'].Value = $p.upn
  $u.Properties['displayName'].Value = $name
  if ($p.given_name) { $u.Properties['givenName'].Value = $p.given_name }
  if ($p.surname) { $u.Properties['sn'].Value = $p.surname }
  if ($p.mail) { $u.Properties['mail'].Value = $p.mail }
  try { $u.CommitChanges() } catch { if ("$_" -match 'exists') { Stop-With 'samename' $name }; Stop-With "$($_.Exception.GetBaseException().Message)" '' }
  try {
    [void]$u.Invoke('SetPassword', @($pw))
    $u.Properties['userAccountControl'].Value = 512
    $u.Properties['pwdLastSet'].Value = 0
    $u.CommitChanges()
  } catch {
    $m = $_.Exception.GetBaseException().Message
    try { $ou.psbase.Children.Remove($u) } catch { }
    Stop-With $m ''
  }
  $u.RefreshCache()
  $failed = @()
  foreach ($g in $groups) { try { [void](Get-Entry $g.dn).Invoke('Add', @($u.Path)) } catch { $failed += $g.name } }
  $guid = $u.psbase.Guid.ToString()
  Write-Answer @{ domain = $base; user = (Format-User (Find-ByGuid $guid)); failed = $failed }
  exit 0
}

$r = Find-ByGuid $p.guid
if (-not $r) { Stop-With 'notfound' '' }
if ($p.action -eq 'get') { Write-Answer @{ domain = $base; user = (Format-User $r) }; exit 0 }
$dn = [string](Get-Value $r 'distinguishedname')
$u = Get-Entry $dn
$why = Get-Why $u
if ($why) { Stop-With 'privileged' $why }
$u.RefreshCache()
$out = @{ domain = $base }
$uac = [int]$u.Properties['userAccountControl'].Value
switch ($p.action) {
  'disable' { if ($uac -band 2) { $out.already = $true } else { $u.Properties['userAccountControl'].Value = $uac -bor 2; $u.CommitChanges() } }
  'enable' { if ($uac -band 2) { $u.Properties['userAccountControl'].Value = $uac -band (-bnot 2); $u.CommitChanges() } else { $out.already = $true } }
  'unlock' {
    if ([int](Get-Value $r 'msds-user-account-control-computed') -band 16) { $u.Properties['lockoutTime'].Value = 0; $u.CommitChanges() } else { $out.already = $true }
  }
  'reset_password' {
    try { [void]$u.Invoke('SetPassword', @($pw)) } catch { Stop-With $_.Exception.GetBaseException().Message '' }
    # The password is changed now: it must reach the console whatever comes.
    for ($i = 0; $i -lt 3; $i++) {
      try { $u.Properties['pwdLastSet'].Value = 0; $u.CommitChanges(); break } catch { Start-Sleep 1; try { $u.RefreshCache() } catch { } }
    }
  }
  'move_ou' {
    $ou = Get-OU $p.ou
    if ((Get-Parent $dn) -eq $p.ou) { $out.already = $true } else { $u.psbase.MoveTo([DirectoryServices.DirectoryEntry]$ou) }
  }
  'remove_groups' {
    $done = @(); $failed = @()
    foreach ($g in @(@($r.Properties['memberof']) | Where-Object { $_ })) {
      try { [void](Get-Entry $g).Invoke('Remove', @($u.Path)); $done += Get-Name $g } catch { $failed += Get-Name $g }
    }
    if (-not $done.Count -and -not $failed.Count) { $out.already = $true }
    $out.removed = @($done | Sort-Object); $out.failed = @($failed)
  }
  default { Stop-With 'unknown action' '' }
}
$out.user = Format-User (Find-ByGuid $p.guid)
Write-Answer $out
