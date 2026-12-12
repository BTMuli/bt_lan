$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding
try {
    if (-not $request.account) {
        $request | Add-Member account ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
    }
    $remote = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')
    $rules = @(
        @{ Name='BangumiToday-LAN-SMB'; Protocol=6; Port='445'; Program='System' },
        @{ Name='BangumiToday-LAN-Discovery'; Protocol=17; Port=[string]$request.port; Program=$request.executable }
    )
    if ($request.invite) {
        $rules += @{ Name='BangumiToday-LAN-Authorize'; Protocol=6; Port='45840'; Program=$request.executable }
    }
    function Get-Share {
        $shares = @(Get-SmbShare | Where-Object { $_.Name -eq $request.shareName })
        if ($shares.Count -gt 1) { throw 'Multiple SMB shares use this name.' }
        if ($shares.Count -eq 1) {
            $expected = [IO.Path]::GetFullPath($request.directory).TrimEnd('\')
            $actual = [IO.Path]::GetFullPath($shares[0].Path).TrimEnd('\')
            if ($shares[0].Special -or $actual -ine $expected) {
                throw 'The share name belongs to another directory. Choose a different SMB share name.'
            }
            return $shares[0]
        }
    }
    if ($request.action -eq 'status') {
        @{shared=($null -ne (Get-Share))} | ConvertTo-Json -Compress
        exit 0
    }
    if ($request.action -eq 'close') {
        $null = Get-Process -Id $request.parentPID -ErrorAction Stop
        $share = Get-Share
        if ($share) { Remove-SmbShare -InputObject $share -Force }
        exit 0
    }
    function Test-Access($share) {
        if (-not $share) { return $false }
        $access = @(Get-SmbShareAccess -InputObject $share)
        if (@($access | Where-Object { $_.AccountName -ieq $request.account -and $_.AccessControlType -eq 'Deny' }).Count) {
            throw 'The current Windows account is explicitly denied access to this share.'
        }
        $allowed = @($access | Where-Object { $_.AccountName -ieq $request.account -and $_.AccessControlType -eq 'Allow' })
        if ($request.mode -eq 'rw') {
            return @($allowed | Where-Object { $_.AccessRight -in @('Change','Full') }).Count -gt 0
        }
        return $allowed.Count -eq 1 -and $allowed[0].AccessRight -eq 'Read'
    }
    function Get-ManagedWrites($share) {
        if (-not $share -or $request.mode -ne 'ro') { return }
        foreach ($entry in Get-SmbShareAccess -InputObject $share) {
            if ($entry.AccessControlType -ne 'Allow' -or $entry.AccessRight -notin @('Change','Full')) { continue }
            $parts = $entry.AccountName.Split('\',2)
            if ($parts.Count -ne 2 -or $parts[0] -ine $env:COMPUTERNAME -or $parts[1] -notmatch '^BTLan-[0-9a-f]{14}$') { continue }
            $user = Get-LocalUser -Name $parts[1] -ErrorAction SilentlyContinue
            if ($user -and $user.Description -eq 'Bangumi Today SMB only (90 days)') { $entry }
        }
    }
    function Test-Firewall {
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($expected in $rules) {
            $matching = @($policy.Rules | Where-Object { $_.Name -eq $expected.Name })
            if ($matching.Count -ne 1) { return $false }
            $rule = $matching[0]
            if (-not $rule.Enabled -or $rule.Direction -ne 1 -or $rule.Action -ne 1 -or
                $rule.Protocol -ne $expected.Protocol -or $rule.LocalPorts -ne $expected.Port -or
                $rule.Profiles -ne 3 -or $rule.ApplicationName -ine $expected.Program) { return $false }
            $masks = @('10.0.0.0/255.0.0.0','172.16.0.0/255.240.0.0','192.168.0.0/255.255.0.0','169.254.0.0/255.255.0.0')
            $addresses = @($rule.RemoteAddresses.Split(','))
            if ((Compare-Object $addresses $masks) -and (Compare-Object $addresses $remote)) { return $false }
        }
        return $true
    }
    function Get-State {
        $share = Get-Share
        $server = Get-SmbServerConfiguration
        $running = (Get-Service LanmanServer).Status -eq 'Running'
        $profiles = @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -in @('Private','DomainAuthenticated') })
        return @{ account=$request.account; ready=($profiles.Count -gt 0 -and $running -and $server.EnableSMB2Protocol -and (Test-Access $share) -and -not @(Get-ManagedWrites $share).Count -and (Test-Firewall)) }
    }
    if ($request.action -eq 'configure') {
        $null = Get-Process -Id $request.parentPID -ErrorAction Stop
        # 同名冲突在任何修改前处理；不重定向共享，不修改其他账户或 NTFS 权限。
        $share = Get-Share
        $null = Test-Access $share
        if (-not @(Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -in @('Private','DomainAuthenticated') }).Count) {
            throw 'Set the trusted network to Private before sharing. Public network settings were not changed.'
        }
        if (-not (Get-SmbServerConfiguration).EnableSMB2Protocol) {
            Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force
        }
        if ((Get-Service LanmanServer).StartType -eq 'Disabled') { Set-Service LanmanServer -StartupType Automatic }
        Start-Service LanmanServer
        if (-not $share) {
            $parameters = @{ Name=$request.shareName; Path=$request.directory; FolderEnumerationMode='AccessBased'; CachingMode='None' }
            if ($request.mode -eq 'rw') { $parameters.ChangeAccess = @($request.account) }
            else { $parameters.ReadAccess = @($request.account) }
            New-SmbShare @parameters | Out-Null
        } elseif (-not (Test-Access $share)) {
            $right = if ($request.mode -eq 'rw') { 'Change' } else { 'Read' }
            $existing = @(Get-SmbShareAccess -InputObject $share | Where-Object { $_.AccountName -ieq $request.account -and $_.AccessControlType -eq 'Allow' })
            if ($existing.Count) { Revoke-SmbShareAccess -InputObject $share -AccountName $request.account -Force | Out-Null }
            Grant-SmbShareAccess -InputObject $share -AccountName $request.account -AccessRight $right -Force | Out-Null
        }
        # A later read-only publish must also downgrade previously invited
        # accounts. An upgrade never silently grants them write access.
        foreach ($entry in Get-ManagedWrites $share) {
            Revoke-SmbShareAccess -InputObject $share -AccountName $entry.AccountName -Force | Out-Null
            Grant-SmbShareAccess -InputObject $share -AccountName $entry.AccountName -AccessRight Read -Force | Out-Null
        }
        if (-not (Test-Firewall)) {
            foreach ($rule in $rules) {
                Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                New-NetFirewallRule -Name $rule.Name -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol $rule.Protocol -LocalPort $rule.Port -Program $rule.Program -Profile Domain,Private -RemoteAddress $remote | Out-Null
            }
        }
    }
    $state = Get-State
    if ($request.report -and -not $state.ready) { throw 'SMB or firewall verification failed; completed system settings are retained for retry.' }
    if ($request.report) { [IO.File]::WriteAllText($request.report, '{"ok":true}'); exit 0 }
    $state | ConvertTo-Json -Compress
} catch {
    $errorResult = @{error=$_.Exception.Message} | ConvertTo-Json -Compress
    if ($request.report) { [IO.File]::WriteAllText($request.report, $errorResult); exit 1 }
    Write-Output $errorResult
}
