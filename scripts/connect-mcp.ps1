$ErrorActionPreference = 'Stop'
# SIN CREDENCIALES: EL AGENTE LLAMA A nexus_connect EN SU PRIMER USO Y EL USUARIO ACEPTA EN LA VENTANA DE NEXUS
$headers = @{ Accept = 'application/json, text/event-stream' }
$initialize = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"codex-setup","version":"1"}}}'
try { $reply = Invoke-RestMethod -Uri 'http://127.0.0.1:1032/mcp' -Method Post -ContentType 'application/json' -Headers $headers -Body $initialize }
catch { throw 'Start Nexus before connecting Codex.' }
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
    # UNA CABECERA DE AUTORIZACION REGISTRADA ANTES YA NO SIRVE: SE RETIRA Y EL RESTO DE LA ENTRADA SE CONSERVA
    $body = [regex]::Replace($existing.Groups['body'].Value, '(?m)^(http_headers|bearer_token_env_var|env_http_headers|http_headers_helper)\s*=.*\r?\n?', '')
    $configText = $configText.Substring(0, $existing.Index) + "[mcp_servers.nexus]`r`n$body" + $configText.Substring($existing.Index + $existing.Length)
} else {
    $configText += "`r`n[mcp_servers.nexus]`r`nurl = `"http://127.0.0.1:1032/mcp`"`r`nstartup_timeout_sec = 15`r`ntool_timeout_sec = 45`r`n"
}
[IO.Directory]::CreateDirectory($codexDirectory) | Out-Null
[IO.File]::WriteAllText($configFile, $configText, [Text.UTF8Encoding]::new($false))
Write-Output 'Nexus MCP verified and registered in Codex at http://127.0.0.1:1032/mcp. New sessions load it; on first use the agent asks for your approval in the Nexus window.'
