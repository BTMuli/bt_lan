$ErrorActionPreference = 'Stop'
$loginCreated = $false
$aclChanged = $false
$shareChanged = $false
function Write-Result([string]$content) {
    $directory = Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($request.report))
    if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The result directory is not a regular local directory.'
    }
    # Never overwrite an existing file from the elevated process.
    $file = [IO.File]::Open($request.report, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $data = [Text.Encoding]::UTF8.GetBytes($content)
        $file.Write($data, 0, $data.Length)
    } finally { $file.Dispose() }
}
try {
    $null = Get-Process -Id $request.parentPID -ErrorAction Stop
    $share = Get-SmbShare -Name $request.shareName -ErrorAction Stop
    $path = [IO.Path]::GetFullPath($request.directory).TrimEnd('\')
    if ($share.Special -or [IO.Path]::GetFullPath($share.Path).TrimEnd('\') -ine $path) {
        throw 'The SMB share does not match the selected directory.'
    }
    if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The selected directory is a reparse point.'
    }

    # Avoid creating a new network principal on a machine where another
    # non-administrative share would immediately grant it broad access.
    $broadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-2', 'S-1-5-32-545', 'S-1-5-113')
    foreach ($other in Get-SmbShare) {
        if ($other.Special -or $other.Name -eq $share.Name) { continue }
        foreach ($entry in Get-SmbShareAccess -InputObject $other) {
            if ($entry.AccessControlType -ne 'Allow') { continue }
            try {
                $sid = [Security.Principal.NTAccount]::new($entry.AccountName).Translate([Security.Principal.SecurityIdentifier]).Value
            } catch {
                throw 'Could not verify permissions on another SMB share.'
            }
            if ($sid -in $broadSids) { throw 'Another SMB share grants access to a broad group. Use system SMB sign-in instead.' }
        }
    }

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class BtLanLogonRights {
    [StructLayout(LayoutKind.Sequential)]
    struct Attributes { public int Length; public IntPtr Root, Name; public uint Flags; public IntPtr Security, Quality; }
    [StructLayout(LayoutKind.Sequential)]
    struct LsaString { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr host, ref Attributes attrs, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LsaString[] names, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    public static void Deny(string sidText) {
        var sid = new SecurityIdentifier(sidText);
        var binary = new byte[sid.BinaryLength];
        sid.GetBinaryForm(binary, 0);
        var attrs = new Attributes();
        attrs.Length = Marshal.SizeOf(typeof(Attributes));
        IntPtr handle;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x810, out handle);
        if (status != 0) throw new System.ComponentModel.Win32Exception((int)LsaNtStatusToWinError(status));
        var text = new [] { "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyBatchLogonRight", "SeDenyServiceLogonRight" };
        var rights = new LsaString[text.Length];
        try {
            for (int n = 0; n < text.Length; n++) {
                ushort length = (ushort)(text[n].Length * 2);
                rights[n] = new LsaString { Length = length, MaximumLength = (ushort)(length + 2), Buffer = Marshal.StringToHGlobalUni(text[n]) };
            }
            status = LsaAddAccountRights(handle, binary, rights, (uint)rights.Length);
            if (status != 0) throw new System.ComponentModel.Win32Exception((int)LsaNtStatusToWinError(status));
        } finally {
            foreach (var item in rights) if (item.Buffer != IntPtr.Zero) Marshal.FreeHGlobal(item.Buffer);
            LsaClose(handle);
        }
    }
}
"@
    $bytes = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $password = 'bT9!' + [Convert]::ToBase64String($bytes)
    $expires = (Get-Date).AddDays(90)
    $user = New-LocalUser -Name $request.user -Password (ConvertTo-SecureString $password -AsPlainText -Force) -Description 'Bangumi Today SMB only (90 days)' -Disabled -AccountExpires $expires -UserMayNotChangePassword
    $loginCreated = $true
    [BtLanLogonRights]::Deny($user.SID.Value)
    $principal = "$env:COMPUTERNAME\$($user.Name)"

    # Only this account is granted rights; do not replace the directory ACL
    # or take ownership. No recursive script and no grant to a broad group.
    $baseAcl = Get-Acl -LiteralPath $path
    if (-not $baseAcl.AreAccessRulesCanonical) { throw 'The directory ACL is not canonical.' }
    $acl = Get-Acl -LiteralPath $path
    $rights = if ($request.mode -eq 'rw') { 'Modify' } else { 'ReadAndExecute' }
    $flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $entry = [Security.AccessControl.FileSystemAccessRule]::new($user.SID, $rights, $flags, 'None', 'Allow')
    $acl.AddAccessRule($entry)
    Set-Acl -LiteralPath $path -AclObject $acl
    $aclChanged = $true
    $access = if ($request.mode -eq 'rw') { 'Change' } else { 'Read' }
    Grant-SmbShareAccess -InputObject $share -AccountName $principal -AccessRight $access -Force | Out-Null
    $shareChanged = $true

    # The elevated child never writes a plaintext password to disk or argv.
    $public = [Security.Cryptography.RSAParameters]::new()
    $public.Modulus = [Convert]::FromBase64String($request.modulus)
    $public.Exponent = [byte[]](1,0,1)
    $rsa = [Security.Cryptography.RSACryptoServiceProvider]::new()
    try {
        $rsa.ImportParameters($public)
        $cipher = $rsa.Encrypt([Text.Encoding]::UTF8.GetBytes($password), $true)
    } finally { $rsa.Dispose() }
    $null = Get-Process -Id $request.parentPID -ErrorAction Stop
    Enable-LocalUser -InputObject $user
    $result = @{user=$principal; encryptedPassword=[Convert]::ToBase64String($cipher)} | ConvertTo-Json -Compress
    Write-Result $result
} catch {
    if ($shareChanged) { Revoke-SmbShareAccess -InputObject $share -AccountName $principal -Force -ErrorAction SilentlyContinue | Out-Null }
    if ($aclChanged) {
        $rollback = Get-Acl -LiteralPath $path
        $rollback.RemoveAccessRuleSpecific($entry)
        Set-Acl -LiteralPath $path -AclObject $rollback -ErrorAction SilentlyContinue
    }
    if ($loginCreated) { Remove-LocalUser -Name $request.user -ErrorAction SilentlyContinue }
    try { Write-Result '{"failed":true}' } catch {}
    exit 1
}
