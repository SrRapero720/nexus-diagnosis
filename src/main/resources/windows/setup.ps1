$ErrorActionPreference = 'Stop'
$global:ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)

# TAREA, ACCESOS DIRECTOS Y ENTRADA DE DESINSTALACION DE LA COPIA EN Program Files.
# SOLO LO INVOCA EL INSTALADOR ELEVADO; LAS RUTAS LLEGAN POR STDIN Y SE VALIDAN CONTRA LA CARPETA PROTEGIDA.
$TaskPath = '\NeXus\'
$TaskName = 'NeXus Diagnosis'
$UninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NeXusDiagnosis'
$MenuLink = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'NeXus Diagnosis.lnk'
$DesktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'NeXus Diagnosis.lnk'

function Escape($value) { return [Security.SecurityElement]::Escape([string]$value) }

function Install-Task($exe, $directory) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    # HighestAvailable ABRE LA APP ELEVADA SIN UAC; PRIORIDAD NORMAL Y SIN EL LIMITE DE 72 h DE WINDOWS.
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>NeXus Telecomm</Author>
    <Description>Abre NeXus Diagnosis con privilegios de administrador sin solicitar UAC.</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>$(Escape $sid)</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"$(Escape $exe)"</Command>
      <Arguments>--elevated-start</Arguments>
      <WorkingDirectory>$(Escape $directory)</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Xml $xml -Force | Out-Null
}

function New-Link($path, $exe, $directory) {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $exe
    $link.WorkingDirectory = $directory
    $link.IconLocation = "$exe,0"
    $link.Description = 'NeXus Diagnosis'
    $link.Save()
}

function Remove-Task {
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    try {
        $service = New-Object -ComObject Schedule.Service
        $service.Connect()
        $folder = $service.GetFolder($TaskPath)
        if ($folder.GetTasks(1).Count -eq 0) { $service.GetFolder('\').DeleteFolder('NeXus', 0) }
    } catch { }
}

$request = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$directory = [IO.Path]::GetFullPath([string]$request.directory)
$exe = Join-Path $directory 'NexusDiagnosis.exe'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
if (!$directory.StartsWith($programFiles + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La carpeta de instalacion debe estar dentro de Program Files.'
}

switch ([string]$request.action) {
    'install' {
        if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Falta el ejecutable instalado.' }
        Install-Task $exe $directory
        New-Link $MenuLink $exe $directory
        if ([bool]$request.desktop) { New-Link $DesktopLink $exe $directory }
        elseif (Test-Path -LiteralPath $DesktopLink) { Remove-Item -LiteralPath $DesktopLink -Force }
        New-Item -Path $UninstallKey -Force | Out-Null
        $values = @{
            DisplayName = 'NeXus Diagnosis'; DisplayVersion = [string]$request.version; Publisher = 'NeXus Telecomm'
            DisplayIcon = "$exe,0"; InstallLocation = $directory
            UninstallString = '"' + (Join-Path $directory 'uninstall.exe') + '" --uninstall'
        }
        foreach ($name in $values.Keys) { New-ItemProperty -Path $UninstallKey -Name $name -Value $values[$name] -PropertyType String -Force | Out-Null }
        foreach ($name in 'NoModify', 'NoRepair') { New-ItemProperty -Path $UninstallKey -Name $name -Value 1 -PropertyType DWord -Force | Out-Null }
        New-ItemProperty -Path $UninstallKey -Name 'EstimatedSize' -Value ([int]$request.sizeKb) -PropertyType DWord -Force | Out-Null
    }
    'uninstall' {
        Remove-Task
        foreach ($path in $MenuLink, $DesktopLink) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
        if (Test-Path -LiteralPath $UninstallKey) { Remove-Item -LiteralPath $UninstallKey -Recurse -Force }
    }
    default { throw 'Accion de instalacion desconocida.' }
}
'{"ok":true}'
