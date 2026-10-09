$ErrorActionPreference = 'Stop'
$global:ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

$result = [ordered]@{
    bridgeMeasured = $false
    bridgeGuids = ''
    bridgeError = ''
    sharingMeasured = $false
    sharedConnections = ''
    sharingError = ''
    forwardingMeasured = $false
    forwardingInterfaces = ''
    forwardingError = ''
}

try {
    $bridgeOutput = @(& (Join-Path ([Environment]::SystemDirectory) 'netsh.exe') bridge show adapter 2>&1)
    if ($LASTEXITCODE -ne 0) { throw ($bridgeOutput -join ' ') }
    $guids = @($bridgeOutput | ForEach-Object { [string]$_ } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 16)
    $result.bridgeMeasured = $true
    $result.bridgeGuids = $guids -join "`n"
} catch {
    $result.bridgeError = $_.Exception.Message
}

try {
    $manager = New-Object -ComObject HNetCfg.HNetShare
    $shared = @()
    $connections = @($manager.EnumEveryConnection())
    $failedConnections = 0
    foreach ($connection in $connections) {
        try {
            $configuration = $manager.INetSharingConfigurationForINetConnection($connection)
            if ($configuration.SharingEnabled) {
                $properties = $manager.NetConnectionProps($connection)
                $shared += ('{0} [{1}] tipo={2}' -f [string]$properties.Name,
                    [string]$properties.Guid, [int]$configuration.SharingConnectionType)
            }
        } catch { $failedConnections++ }
    }
    $result.sharingMeasured = $failedConnections -eq 0
    $result.sharedConnections = @($shared | Select-Object -First 16) -join "`n"
    if ($failedConnections -gt 0) {
        $result.sharingError = "$failedConnections de $($connections.Count) conexiones no pudieron consultarse"
    }
} catch {
    $result.sharingError = $_.Exception.Message
}

try {
    $forwarding = @(Get-NetIPInterface -IncludeAllCompartments -ErrorAction Stop |
        Where-Object { $_.Forwarding -eq 'Enabled' -and $_.InterfaceIndex -ne 1 } |
        ForEach-Object { '{0} [if={1}, {2}]' -f [string]$_.InterfaceAlias,
            [int]$_.InterfaceIndex, [string]$_.AddressFamily } |
        Sort-Object -Unique | Select-Object -First 32)
    $result.forwardingMeasured = $true
    $result.forwardingInterfaces = $forwarding -join "`n"
} catch {
    $result.forwardingError = $_.Exception.Message
}

$result | ConvertTo-Json -Compress
