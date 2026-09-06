$ErrorActionPreference = 'Stop'
$global:ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)

function Find-Adapter($request) {
    $guid = [guid]::Empty
    if (![guid]::TryParse([string]$request.ifGuid, [ref]$guid) -or [int]$request.ifIndex -lt 1) {
        throw 'Identidad del adaptador invalida.'
    }
    $found = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $null -ne $_.InterfaceGuid -and [guid]$_.InterfaceGuid -eq $guid -and $_.ifIndex -eq $request.ifIndex })
    if ($found.Count -ne 1) { throw 'El adaptador ya no esta disponible con la misma identidad.' }
    if ($request.operation -eq 'apply' -and ![string]::Equals([string]$found[0].PnPDeviceID, [string]$request.deviceId, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'El dispositivo del adaptador cambio; vuelve a abrir sus ajustes.'
    }
    return $found[0]
}

function Read-Properties($adapter) {
    $escaped = [Management.Automation.WildcardPattern]::Escape([string]$adapter.Name)
    return @(Get-NetAdapterAdvancedProperty -Name $escaped -IncludeHidden -AllProperties -ErrorAction Stop |
        Where-Object { $_.Name -ceq $adapter.Name -and $_.InterfaceDescription -ceq $adapter.InterfaceDescription })
}

function Read-Parameters($adapter) {
    $result = @{}
    if ([string]::IsNullOrWhiteSpace([string]$adapter.PnPDeviceID)) { return $result }
    $device = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Enum\' + $adapter.PnPDeviceID)
    if ($null -eq $device) { return $result }
    try { $driver = [string]$device.GetValue('Driver') } finally { $device.Dispose() }
    if ($driver -notmatch '^\{4[dD]36[eE]972-[eE]325-11[cC][eE]-[bB][fF][cC]1-08002[bB][eE]10318\}\\[0-9]{4}$') { return $result }
    $parameters = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Class\' + $driver + '\Ndi\Params')
    if ($null -eq $parameters) { return $result }
    try {
        foreach ($name in $parameters.GetSubKeyNames()) {
            $key = $parameters.OpenSubKey($name)
            try {
                $metadata = @{}
                foreach ($entry in $key.GetValueNames()) { $metadata[$entry] = $key.GetValue($entry, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
                $result[$name] = $metadata
            } finally { $key.Dispose() }
        }
    } finally { $parameters.Dispose() }
    return $result
}

function Long-Value($value) {
    $number = [long]0
    if ($null -ne $value -and [long]::TryParse([string]$value, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { return $number }
    return $null
}

function Describe-Setting($property, $parameters) {
    $key = [string]$property.RegistryKeyword
    $label = [string]$property.DisplayName
    $values = @($property.RegistryValue | ForEach-Object { [string]$_ })
    $choices = @()
    $kind = 'READ_ONLY'
    $min = $null; $max = $null; $step = $null; $limit = $null
    $optional = $false; $uppercase = $false
    $note = 'El controlador no publica restricciones editables para este valor.'
    $metadata = $parameters[$key]
    if (![string]::IsNullOrWhiteSpace($label) -and $values.Count -eq 1 -and [int]$property.RegistryDataType -in @(1, 2, 4, 7, 11)) {
        $valid = @($property.ValidRegistryValues)
        $labels = @($property.ValidDisplayValues)
        if ($valid.Count -gt 0 -and $null -ne $valid[0] -and $valid.Count -eq $labels.Count) {
            for ($i = 0; $i -lt $valid.Count; $i++) { $choices += @{ value = [string]$valid[$i]; label = [string]$labels[$i] } }
            $kind = 'CHOICE'; $note = 'Opciones publicadas por el controlador.'
        } elseif ([string]$property.NumericParameterBaseValue -eq '10') {
            $min = Long-Value $property.NumericParameterMinValue
            $max = Long-Value $property.NumericParameterMaxValue
            $step = Long-Value $property.NumericParameterStepValue
            if ($null -ne $min -and $null -ne $max -and $null -ne $step -and $step -gt 0 -and $max -ge $min) {
                $kind = 'NUMBER'; $note = 'Limites e intervalo publicados por el controlador.'
            }
        } elseif ($null -ne $metadata -and [string]$metadata['type'] -eq 'edit') {
            $limit = Long-Value $metadata['limittext']
            $extra = @($metadata.Keys | Where-Object { $_ -notin @('type', 'paramdesc', 'default', 'optional', 'limittext', 'uppercase') })
            if ($extra.Count -eq 0 -and $null -ne $limit -and $limit -ge 1 -and $limit -le 4096) {
                $kind = 'TEXT'; $note = 'Longitud maxima publicada en Ndi\Params.'
                $optional = [string]$metadata['optional'] -eq '1'
                $uppercase = [string]$metadata['uppercase'] -eq '1'
            } elseif ($extra.Count -gt 0) {
                $note = 'El controlador publica restricciones de texto adicionales.'
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($label)) { $label = $key; $note = 'Valor interno del controlador.' }
    if ($values.Count -ne 1) { $note = 'El controlador no publica un valor individual restaurable.' }
    $setting = @{ key = $key; label = $label; values = $values; kind = $kind; choices = $choices; min = $min; max = $max; step = $step; maxLength = $limit; note = $note; optional = $optional; uppercase = $uppercase }
    if ($kind -ne 'READ_ONLY') {
        try { Validate-Change ([pscustomobject]@{ expected = $values; values = $values }) $setting }
        catch { $setting.kind = 'READ_ONLY'; $setting.note = 'El valor actual no cumple las restricciones publicadas; no se puede garantizar su restauracion.' }
    }
    return $setting
}

function Value-Text($value) {
    if ($null -eq $value) { return $null }
    if ($value -is [string]) { return $value }
    if ($value -is [DateTime]) { return $value.ToString('o') }
    if ($value -is [ValueType]) { return [Convert]::ToString($value, [Globalization.CultureInfo]::InvariantCulture) }
    return ConvertTo-Json -InputObject (Raw-Value $value 0) -Depth 32 -Compress
}

function Raw-Value($value, [int]$depth) {
    if ($depth -gt 16) { throw 'La estructura del controlador excede la profundidad admitida; no se ha truncado su contenido.' }
    if ($null -eq $value -or $value -is [string] -or $value -is [ValueType]) { return $value }
    if ($value -is [Collections.IDictionary]) {
        $fields = [ordered]@{}
        foreach ($key in $value.Keys) { $fields[[string]$key] = Raw-Value $value[$key] ($depth + 1) }
        return $fields
    }
    if ($value -is [Collections.IEnumerable]) {
        $items = New-Object 'Collections.Generic.List[object]'
        foreach ($item in $value) { $items.Add((Raw-Value $item ($depth + 1))) }
        return ,$items.ToArray()
    }
    # LOS OBJETOS CIM ANIDADOS EXPONEN SUS DATOS, SIN SERIALIZAR METADATOS INTERNOS DEL CLIENTE CIM.
    $properties = $value.PSObject.Properties
    if ($null -ne $value.CimInstanceProperties) { $properties = $value.CimInstanceProperties }
    $fields = [ordered]@{}
    foreach ($property in $properties) { $fields[$property.Name] = Raw-Value $property.Value ($depth + 1) }
    return $fields
}

function Add-Values($rows, [string]$section, $objects) {
    $index = 0
    foreach ($object in @($objects)) {
        if ($null -eq $object) { continue }
        $index++
        $properties = $object.PSObject.Properties
        if ($null -ne $object.CimInstanceProperties) { $properties = $object.CimInstanceProperties }
        foreach ($property in $properties) {
            $type = [string]$property.CimType
            if ([string]::IsNullOrWhiteSpace($type)) {
                $type = if ($null -eq $property.Value) { 'null' } else { $property.Value.GetType().Name }
            }
            $name = [string]$property.Name
            if (@($objects).Count -gt 1) { $name = '[' + $index + '] ' + $name }
            $rows.Add(@{ section = $section; name = $name; type = $type; value = (Value-Text $property.Value) })
        }
    }
}

function Capture-Adapter($request) {
    $adapter = Find-Adapter $request
    $rows = New-Object 'Collections.Generic.List[object]'
    $notes = New-Object 'Collections.Generic.List[string]'
    $settings = @()
    Add-Values $rows 'Adaptador' @($adapter)
    $escaped = [Management.Automation.WildcardPattern]::Escape([string]$adapter.Name)
    foreach ($source in @('Get-NetAdapterStatistics', 'Get-NetAdapterHardwareInfo', 'Get-NetAdapterPowerManagement', 'Get-NetAdapterBinding', 'Get-NetAdapterRss', 'Get-NetAdapterRsc')) {
        try {
            $data = @(& $source -Name $escaped -IncludeHidden -ErrorAction Stop)
            if ($data.Count -eq 0) { $notes.Add($source + ': el controlador no devuelve datos.') }
            Add-Values $rows $source $data
        } catch { $notes.Add($source + ': ' + $_.Exception.Message) }
    }
    foreach ($source in @('Get-NetIPAddress', 'Get-NetIPInterface')) {
        try {
            $data = @(& $source -InterfaceIndex $adapter.ifIndex -ErrorAction Stop)
            if ($data.Count -eq 0) { $notes.Add($source + ': no devuelve datos.') }
            Add-Values $rows $source $data
        } catch { $notes.Add($source + ': ' + $_.Exception.Message) }
    }
    try {
        $parameters = Read-Parameters $adapter
        foreach ($key in $parameters.Keys) {
            foreach ($entry in $parameters[$key].Keys) {
                $value = $parameters[$key][$entry]
                $type = if ($null -eq $value) { 'null' } else { $value.GetType().Name }
                $rows.Add(@{ section = 'Ndi\Params'; name = $key + '\' + $entry; type = $type; value = (Value-Text $value) })
            }
        }
    } catch { $parameters = @{}; $notes.Add('Ndi\Params: ' + $_.Exception.Message) }
    try {
        foreach ($property in @(Read-Properties $adapter)) {
            $settings += Describe-Setting $property $parameters
            Add-Values $rows ('Avanzado / ' + $property.RegistryKeyword) @($property)
        }
        if ($settings.Count -eq 0) { $notes.Add('El controlador no publica propiedades avanzadas.') }
    } catch { $notes.Add('Propiedades avanzadas: ' + $_.Exception.Message) }
    if (![string]::IsNullOrWhiteSpace([string]$adapter.PnPDeviceID)) {
        try {
            $pnp = @(Get-PnpDevice -InstanceId $adapter.PnPDeviceID -ErrorAction Stop)
            Add-Values $rows 'Dispositivo PnP' $pnp
            foreach ($property in @(Get-PnpDeviceProperty -InstanceId $adapter.PnPDeviceID -ErrorAction Stop)) {
                $rows.Add(@{ section = 'Propiedades PnP'; name = [string]$property.KeyName; type = [string]$property.Type; value = (Value-Text $property.Data) })
            }
        } catch { $notes.Add('Propiedades PnP: ' + $_.Exception.Message) }
    } else { $notes.Add('El adaptador no publica una identidad de dispositivo PnP.') }
    $null = Find-Adapter $request
    return @{ ifIndex = [int]$adapter.ifIndex; ifGuid = [string]$adapter.InterfaceGuid; deviceId = [string]$adapter.PnPDeviceID;
        name = [string]$adapter.Name; settings = @($settings); values = @($rows.ToArray()); notes = @($notes.ToArray()) }
}

function Same-Values($left, $right) {
    $a = @($left); $b = @($right)
    if ($a.Count -ne $b.Count) { return $false }
    for ($i = 0; $i -lt $a.Count; $i++) { if (![string]::Equals([string]$a[$i], [string]$b[$i], [StringComparison]::Ordinal)) { return $false } }
    return $true
}

function Validate-Change($change, $setting) {
    if ($setting.kind -eq 'READ_ONLY') { throw ('El ajuste es de solo lectura: ' + $setting.label) }
    if (!(Same-Values $change.expected $setting.values)) { throw ('El valor cambio; actualiza los ajustes: ' + $setting.label) }
    if (@($change.values).Count -ne 1 -or @($change.expected).Count -ne 1 -or $change.values[0] -isnot [string]) { throw 'El ajuste requiere un unico valor de texto.' }
    $value = [string]$change.values[0]
    if ($value.Length -gt 4096 -or $value -match '[\x00-\x1f\x7f]') { throw ('Valor invalido: ' + $setting.label) }
    switch ($setting.kind) {
        'CHOICE' {
            if (@($setting.choices | Where-Object { [string]::Equals($_.value, $value, [StringComparison]::Ordinal) }).Count -eq 0) {
                throw ('Opcion no admitida: ' + $setting.label)
            }
        }
        'NUMBER' {
            $number = Long-Value $value
            if ($value -notmatch '^-?[0-9]+$' -or $null -eq $number -or $number -lt $setting.min -or $number -gt $setting.max -or
                (([decimal]$number - [decimal]$setting.min) % [decimal]$setting.step) -ne 0) { throw ('Valor fuera del rango o intervalo del controlador: ' + $setting.label) }
        }
        'TEXT' {
            if ($value.Length -gt $setting.maxLength -or (!$setting.optional -and $value.Length -eq 0) -or
                ($setting.uppercase -and ![string]::Equals($value, $value.ToUpperInvariant(), [StringComparison]::Ordinal))) {
                throw ('Texto fuera de las restricciones del controlador: ' + $setting.label)
            }
        }
        default { throw 'Tipo de ajuste no admitido.' }
    }
}

function Apply-Adapter($request) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Se requieren permisos de administrador.' }
    $adapter = Find-Adapter $request
    $properties = @(Read-Properties $adapter)
    $parameters = Read-Parameters $adapter
    $changes = @($request.changes)
    if ($changes.Count -lt 1 -or $changes.Count -gt 128 -or $request.restart -isnot [bool]) { throw 'Peticion de cambios invalida.' }
    $plan = New-Object 'Collections.Generic.List[object]'
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    # SE VALIDAN TODOS LOS CAMBIOS CONTRA EL CONTROLADOR ANTES DE LA PRIMERA ESCRITURA.
    foreach ($change in $changes) {
        if ($change.key -isnot [string] -or !$seen.Add($change.key)) { throw 'Ajuste duplicado o invalido.' }
        $found = @($properties | Where-Object { $_.RegistryKeyword -ceq $change.key })
        if ($found.Count -ne 1) { throw ('El ajuste ya no esta disponible: ' + $change.key) }
        $setting = Describe-Setting $found[0] $parameters
        Validate-Change $change $setting
        $plan.Add(@{ property = $found[0]; key = $change.key; before = @($setting.values); after = @($change.values) })
    }
    return Commit-Changes $request $plan
}

function Commit-Changes($request, $plan) {
    $written = New-Object 'Collections.Generic.List[object]'
    $restarted = $false
    try {
        foreach ($item in $plan) {
            $current = @(Read-Properties (Find-Adapter $request))
            $found = @($current | Where-Object { $_.RegistryKeyword -ceq $item.key })
            if ($found.Count -ne 1 -or !(Same-Values $found[0].RegistryValue $item.before)) { throw ('El ajuste cambio durante la aplicacion: ' + $item.key) }
            # INPUTOBJECT CONSERVA LA IDENTIDAD EXACTA Y EVITA INTERPRETAR ASTERISCOS DEL REGISTRYKEYWORD.
            $written.Add($item)
            Set-NetAdapterAdvancedProperty -InputObject $found[0] -RegistryValue ([string[]]$item.after) -NoRestart -Confirm:$false -ErrorAction Stop
        }
        $current = @(Read-Properties (Find-Adapter $request))
        foreach ($item in $plan) {
            $found = @($current | Where-Object { $_.RegistryKeyword -ceq $item.key })
            if ($found.Count -ne 1 -or !(Same-Values $found[0].RegistryValue $item.after)) { throw ('El controlador no confirmo el valor de ' + $item.key) }
        }
        if ($request.restart) {
            $restarted = $true
            Restart-NetAdapter -InputObject (Find-Adapter $request) -Confirm:$false -ErrorAction Stop
            $current = @(Read-Properties (Find-Adapter $request))
            foreach ($item in $plan) {
                $found = @($current | Where-Object { $_.RegistryKeyword -ceq $item.key })
                if ($found.Count -ne 1 -or !(Same-Values $found[0].RegistryValue $item.after)) { throw ('El controlador cambio el valor tras reiniciar: ' + $item.key) }
            }
        }
        $reason = if ($request.restart) { 'Ajustes aplicados y adaptador reiniciado.' } else { 'Ajustes guardados; reinicia el adaptador para activarlos.' }
        return @{ applied = $true; reverted = $false; restartRequired = !$request.restart; reason = $reason }
    } catch {
        $failure = $_.Exception.Message
        $rollback = New-Object 'Collections.Generic.List[string]'
        # EL FALLO DE UN CAMBIO TAMBIEN PUEDE HABER ESCRITO: SE INCLUYE EN LA REVERSION.
        for ($i = $written.Count - 1; $i -ge 0; $i--) {
            $item = $written[$i]
            try {
                $current = @(Read-Properties (Find-Adapter $request))
                $found = @($current | Where-Object { $_.RegistryKeyword -ceq $item.key })
                if ($found.Count -ne 1) { throw ('No se encuentra ' + $item.key) }
                Set-NetAdapterAdvancedProperty -InputObject $found[0] -RegistryValue ([string[]]$item.before) -NoRestart -Confirm:$false -ErrorAction Stop
            } catch { $rollback.Add($_.Exception.Message) }
        }
        try {
            if ($restarted -and $written.Count -gt 0) { Restart-NetAdapter -InputObject (Find-Adapter $request) -Confirm:$false -ErrorAction Stop }
            $current = @(Read-Properties (Find-Adapter $request))
            foreach ($item in $written) {
                $found = @($current | Where-Object { $_.RegistryKeyword -ceq $item.key })
                if ($found.Count -ne 1 -or !(Same-Values $found[0].RegistryValue $item.before)) { throw ('No se pudo verificar la reversion de ' + $item.key) }
            }
        } catch { $rollback.Add($_.Exception.Message) }
        if ($rollback.Count -gt 0) { $failure += ' Reversion incompleta: ' + [string]::Join('; ', $rollback.ToArray()) }
        elseif ($written.Count -gt 0) { $failure += ' Se restauraron los valores anteriores.' }
        return @{ applied = $false; reverted = ($written.Count -gt 0 -and $rollback.Count -eq 0); restartRequired = ($rollback.Count -gt 0); reason = $failure }
    }
}

try {
    $inputJson = [Console]::In.ReadToEnd()
    if ([Text.Encoding]::UTF8.GetByteCount($inputJson) -gt 32768) { throw 'La peticion excede el tamano permitido.' }
    $request = ConvertFrom-Json -InputObject $inputJson
    if ($request.operation -eq 'capture') { $result = Capture-Adapter $request }
    elseif ($request.operation -eq 'apply') { $result = Apply-Adapter $request }
    else { throw 'Operacion desconocida.' }
    ConvertTo-Json -InputObject $result -Depth 12 -Compress
} catch {
    if ($null -ne $request -and $request.operation -eq 'apply') {
        ConvertTo-Json -InputObject @{ applied = $false; reverted = $false; restartRequired = $false; reason = $_.Exception.Message } -Compress
    } else { ConvertTo-Json -InputObject @{ error = $_.Exception.Message } -Compress }
}
