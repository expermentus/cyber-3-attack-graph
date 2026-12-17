$period   = 30 * 24 * 3600 * 1000
$xpath = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $period]] and EventData[(Data[@Name='LogonType']=2 or Data[@Name='LogonType']=3 or Data[@Name='LogonType']=10 or Data[@Name='LogonType']=11) and Data[@Name='TargetDomainName']!='NT AUTHORITY' and Data[@Name='TargetDomainName']!='Window Manager' and Data[@Name='TargetDomainName']!='Font Driver Host' and Data[@Name='TargetDomainName']!='$env:COMPUTERNAME']]"
$oldest = (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue).TimeCreated
$users = @{}

Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction SilentlyContinue | ForEach-Object {
    $p    = $_.Properties
    $user = "$($p[6].Value)\$($p[5].Value)"

    if ($_.Version -ge 2 -and $p[-2].Value -ne 0 -and $p[-1].Value -eq '%%1842') { return }

    if (-not $users.ContainsKey($user)) {
        $users[$user] = [pscustomobject]@{
            User       = $user
            Logons     = 0
            Types      = [Collections.Generic.SortedSet[int]]::new()
            LastLogon  = $_.TimeCreated
            LastFromIP = $p[18].Value                 
        }
    }

    $users[$user].Logons++
    [void]$users[$user].Types.Add([int]$p[8].Value)   
}

$users.Values | Sort-Object Logons -Descending | Select-Object `
    @{n='Computer';      e={$env:COMPUTERNAME}},
    User,
    Logons,
    @{n='Types';         e={$_.Types -join ','}},
    LastLogon,
    LastFromIP,
    @{n='LogCoversFrom'; e={$oldest}}