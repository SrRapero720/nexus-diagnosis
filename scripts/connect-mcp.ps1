param([string]$NexusDirectory = (Join-Path $env:APPDATA 'nexus-diagnosis'))
$ErrorActionPreference = 'Stop'
$tokenFile = Join-Path $NexusDirectory '.nexus-mcp/token'
if (-not (Test-Path -LiteralPath $tokenFile)) { throw 'Start Nexus before connecting Codex.' }
$nexusToken = [IO.File]::ReadAllText($tokenFile).Trim()
if ($nexusToken -notmatch '^[0-9a-f]{64}$') { throw 'The Nexus token is invalid.' }
$headers = @{ Authorization = "Bearer $nexusToken"; Accept = 'application/json, text/event-stream' }
$initialize = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"codex-setup","version":"1"}}}'
$reply = Invoke-RestMethod -Uri 'http://127.0.0.1:1032/mcp' -Method Post -ContentType 'application/json' -Headers $headers -Body $initialize
if ($reply.result.serverInfo.name -ne 'nexus') { throw 'Port 1032 is not serving Nexus MCP.' }
$codexDirectory = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' }
$configFile = Join-Path $codexDirectory 'config.toml'
$configText = if (Test-Path -LiteralPath $configFile) { [IO.File]::ReadAllText($configFile) } else { '' }
$sectionPattern = '(?ms)^\[mcp_servers\.nexus\]\s*\r?\n(?<body>.*?)(?=^\[|\z)'
$existing = [regex]::Match($configText, $sectionPattern)
if ($existing.Success) {
    if ($existing.Groups['body'].Value -notmatch 'url\s*=\s*"http://127\.0\.0\.1:1032/mcp"') {
        throw 'A different server already uses the name nexus. Rename that entry before running this script.'
    }
    if ($configText -match '(?m)^\[mcp_servers\.nexus\.') {
        throw 'The existing nexus server has nested configuration. Update its Authorization header manually to preserve those settings.'
    }
    $body = $existing.Groups['body'].Value
    $body = [regex]::Replace($body, '(?m)^(http_headers|bearer_token_env_var|env_http_headers|http_headers_helper)\s*=.*\r?\n?', '')
    $replacement = "[mcp_servers.nexus]`r`nhttp_headers = { Authorization = `"Bearer $nexusToken`" }`r`n$body"
    $configText = $configText.Substring(0, $existing.Index) + $replacement + $configText.Substring($existing.Index + $existing.Length)
} else {
    $configText += "`r`n[mcp_servers.nexus]`r`nurl = `"http://127.0.0.1:1032/mcp`"`r`nhttp_headers = { Authorization = `"Bearer $nexusToken`" }`r`nstartup_timeout_sec = 15`r`ntool_timeout_sec = 45`r`n"
}
[IO.Directory]::CreateDirectory($codexDirectory) | Out-Null
[IO.File]::WriteAllText($configFile, $configText, [Text.UTF8Encoding]::new($false))
Write-Output 'Nexus MCP verified and configured in Codex at http://127.0.0.1:1032/mcp. New sessions load this connection.'
