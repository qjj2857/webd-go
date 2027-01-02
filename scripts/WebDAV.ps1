[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidateSet('Check','Map','Disconnect')][string]$Action='Check',
    [ValidatePattern('^[a-zA-Z]$')][string]$Drive='W',
    [string]$Server,
    [ValidateRange(1,65535)][int]$Port=443,
    [string]$User,
    [switch]$Persistent
)
$ErrorActionPreference='Stop'
$letter=$Drive.ToUpperInvariant()+':'
$svc=Get-Service WebClient -ErrorAction SilentlyContinue
if ($Action -eq 'Check') {
    $params=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters' -ErrorAction SilentlyContinue
    $limit=$params.FileSizeLimitInBytes
    if ($null -eq $limit) { $limit=50000000 }
    [pscustomobject]@{
        WebClient=if ($svc) { $svc.Status } else { 'Unavailable' }
        StartType=if ($svc) { $svc.StartType } else { 'Unavailable' }
        FileSizeLimitBytes=([int64]$limit -band 4294967295L)
        Drive=$letter
        InUse=[bool](Get-PSDrive -Name $Drive -ErrorAction SilentlyContinue)
    }
    return
}
if (!$Server -or [Uri]::CheckHostName($Server) -ne [UriHostNameType]::Dns -or $Server -notmatch '^[a-zA-Z0-9.-]+$') { throw 'Supply the DNS name only, without scheme, port or path.' }
$endpoint='\\'+$Server+'@SSL'
if ($Port -ne 443) { $endpoint+='@'+$Port }
$endpoint+='\DavWWWRoot'
if ($Action -eq 'Map') {
    if (!$User -or $User -match '[\x00-\x1f"/]') { throw 'Supply -User. The password will be requested by Windows.' }
    if (Get-PSDrive -Name $Drive -ErrorAction SilentlyContinue) { throw 'Drive letter already in use.' }
    if (!$PSCmdlet.ShouldProcess("$letter -> $endpoint",'Map HTTPS WebDAV')) { return }
    if (!$svc -or $svc.Status -ne 'Running') { throw 'WebClient is not running. No service changes were made.' }
    $persist=if ($Persistent) { '/persistent:yes' } else { '/persistent:no' }
    & "$env:SystemRoot\System32\net.exe" use $letter $endpoint '*' "/user:$User" $persist
} else {
    if (!$PSCmdlet.ShouldProcess("$letter -> $endpoint",'Disconnect matching WebDAV drive')) { return }
    $disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$letter'"
    if (!$disk -or $disk.DriveType -ne 4 -or ([string]$disk.ProviderName).TrimEnd('\') -ne $endpoint) { throw 'Drive does not match this WebDAV endpoint. Nothing disconnected.' }
    & "$env:SystemRoot\System32\net.exe" use $letter /delete
}
if ($LASTEXITCODE -ne 0) { throw "net use failed ($LASTEXITCODE)" }
