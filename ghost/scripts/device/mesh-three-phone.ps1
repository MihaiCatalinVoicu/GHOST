[CmdletBinding()]
param(
    [string]$A, [string]$B, [string]$C, [string]$Apk,
    [string]$Adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe",
    [switch]$Run,
    [switch]$RebootRelay
)

$ErrorActionPreference = 'Stop'
$app = 'org.ghost.app.meshtriplet'
$runner = "$app/org.ghost.app.gate.GateInstrumentation"

function Invoke-Adb([string]$Device, [string[]]$Command) {
    $result = & $Adb -s $Device @Command
    if ($LASTEXITCODE -ne 0) { throw "ADB failed on $Device ($LASTEXITCODE)." }
    $result
}

function Invoke-Gate([string]$Device, [string[]]$Fields) {
    $extras = for ($i = 0; $i -lt $Fields.Length; $i += 2) {
        '-e'
        $Fields[$i]
        $Fields[$i + 1]
    }
    $result = @{}
    $code = $null
    foreach ($line in (Invoke-Adb $Device (@('shell', 'am', 'instrument', '-w') + $extras + $runner))) {
        if ($line -match '^INSTRUMENTATION_RESULT: ([^=]+)=(.*)$') { $result[$Matches[1]] = $Matches[2] }
        if ($line -match '^INSTRUMENTATION_CODE: (.+)$') { $code = $Matches[1] }
    }
    if ($code -ne '-1' -or $result.error) { throw "$($Fields[1]) failed on $Device. $($result.error)" }
    $result
}

function Expect($Actual, $Expected, [string]$What) {
    if ($Actual -cne $Expected) { throw "$What expected $Expected, got $Actual." }
}

function Read-Wifi([string]$Device) {
    (Invoke-Adb $Device @('shell', 'cmd', 'wifi', 'status') | Select-Object -First 1) -match '(?i)wifi is enabled'
}

function Assert-Isolated([string]$Device, [bool]$Wifi) {
    Expect ((Invoke-Adb $Device @('shell', 'settings', 'get', 'global', 'airplane_mode_on')) -join '') '1' 'Airplane mode'
    if (!(Invoke-Adb $Device @('shell', 'dumpsys', 'connectivity') |
            Select-String '^\s*Active default network: (none|null)\s*$')) {
        throw "A default network is present on $Device, or Android did not report its state."
    }
    Expect (Read-Wifi $Device) $Wifi "Wi-Fi radio on $Device"
}

function Set-Wifi([string]$Device, [bool]$Enabled) {
    $action = if ($Enabled) { 'enable' } else { 'disable' }
    $null = Invoke-Adb $Device @('shell', 'svc', 'wifi', $action)
    for ($i = 0; $i -lt 12; $i++) {
        if ((Read-Wifi $Device) -eq $Enabled) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Wi-Fi radio failed to change state on $Device."
}

function Get-BootId([string]$Device) {
    $bootId = (Invoke-Adb $Device @('shell', 'cat', '/proc/sys/kernel/random/boot_id')) -join ''
    if ($bootId -notmatch '^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$') {
        throw "No valid Linux boot ID reported on $Device."
    }
    $bootId
}

function Restart-Relay([string]$Device) {
    Assert-Isolated $Device $false
    $previous = Get-BootId $Device
    "B boot ID before reboot: $previous"
    $null = Invoke-Adb $Device @('reboot')

    $booted = $false
    $deadline = (Get-Date).AddMinutes(4)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $state = (& $Adb -s $Device get-state 2>$null) -join ''
        if ($LASTEXITCODE -ne 0 -or $state -ne 'device') { continue }
        $bootId = Get-BootId $Device
        $completed = (Invoke-Adb $Device @('shell', 'getprop', 'sys.boot_completed')) -join ''
        if ($bootId -ne $previous -and $completed -eq '1') { $booted = $true; break }
    }
    if (!$booted) { throw 'B did not report a new completed Android boot.' }
    "B boot ID after reboot: $bootId"
    Assert-Isolated $Device $false
    $null = Invoke-Adb $Device @('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')

    $deadline = (Get-Date).AddMinutes(8)
    $announced = $false
    while ((Get-Date) -lt $deadline) {
        $userState = (Invoke-Adb $Device @('shell', 'am', 'get-started-user-state', '0')) -join ''
        if ($userState -eq 'RUNNING_UNLOCKED') {
            Assert-Isolated $Device $false
            'B Android user storage unlocked; radio still off'
            return
        }
        if (!$announced) {
            'ACTION REQUIRED: unlock B after Android reboot to open the encrypted app database'
            $announced = $true
        }
        Start-Sleep -Seconds 5
    }
    throw 'B rebooted, but Android user storage stayed locked.'
}

function Get-VerifiedContact([string]$Device, [string]$Card) {
    $r = Invoke-Gate $Device @('cmd', 'add-contact', 'source', 'qr', 'card', $Card)
    if ($r.result -notin 'ADDED', 'ALREADY_KNOWN') { throw "QR import returned $($r.result)." }
    $contact = (Invoke-Gate $Device @('cmd', 'mesh-forward-contact', 'card', $Card)).contact
    if ($contact -notmatch '^[0-9a-f]{32}$') { throw 'Verified QR contact could not be resolved.' }
    $contact
}

function Set-MeshPolicy([string]$Device, [string]$Forwarding) {
    $policy = Invoke-Gate $Device @('cmd', 'mesh-policy', 'mode', 'LOCAL_ONLY', 'gateway', 'false', 'forwarding', $Forwarding)
    Expect $policy.result 'PASSED' 'Local mesh policy'
}

function Install-Binding([string]$From, [string]$To, [string]$ToContact, [string]$FromContact) {
    $qr = (Invoke-Gate $From @('cmd', 'mesh-forward-device-qr', 'contact', $ToContact)).payload
    $accepted = Invoke-Gate $To @('cmd', 'mesh-accept', 'contact', $FromContact, 'payload', $qr)
    Expect $accepted.result 'PASSED' 'Device binding'
}

function Install-Grant([string]$From, [string]$To, [string]$ToContact, [string]$FromContact, [string]$Destination) {
    $fields = @('cmd', 'mesh-prepare', 'contact', $ToContact)
    if ($Destination) { $fields += @('destination', $Destination) }
    $prepared = Invoke-Gate $From $fields
    Expect $prepared.result 'PASSED' 'Grant preparation'
    $accepted = Invoke-Gate $To @('cmd', 'mesh-accept', 'contact', $FromContact, 'payload', $prepared.payload)
    Expect $accepted.result 'PASSED' 'Grant acceptance'
}

function Invoke-Hop([string]$Left, [string]$Right, [string[]]$LeftFields, [string[]]$RightFields) {
    $jobs = @()
    $gateDef = (Get-Command Invoke-Gate).Definition
    $adbDef = (Get-Command Invoke-Adb).Definition
    try {
        for ($i = 0; $i -lt 2; $i++) {
            $device = @($Left, $Right)[$i]
            $fields = if ($i -eq 0) { $LeftFields } else { $RightFields }
            $jobs += Start-Job -ScriptBlock {
                param($Adb, $runner, $device, $fields, $gateDef, $adbDef)
                $script:Adb = $Adb
                $script:runner = $runner
                Set-Item Function:Invoke-Adb ([scriptblock]::Create($adbDef))
                Set-Item Function:Invoke-Gate ([scriptblock]::Create($gateDef))
                Invoke-Gate $device $fields
            } -ArgumentList $Adb, $runner, $device, $fields, $gateDef, $adbDef
        }
        foreach ($job in $jobs) {
            $result = Receive-Job $job -Wait
            Expect $result.result 'PASSED' 'Mesh session'
            $result
        }
    } finally {
        $jobs | Remove-Job -Force
    }
}

$available = @{}
foreach ($line in (& $Adb devices)) {
    if ($line -match '^(\S+)\s+(device|unauthorized|offline)$') { $available[$Matches[1]] = $Matches[2] }
}
if ($LASTEXITCODE -ne 0) { throw 'ADB inventory failed.' }
$selected = @($A, $B, $C) | Where-Object { $_ }
if (!$selected) { $selected = @($available.Keys) }
if (($selected | Sort-Object -Unique).Count -ne @($selected).Count) { throw 'Choose distinct A, B and C devices.' }
foreach ($device in $selected) {
    if ($device -match ':' -or $available[$device] -ne 'device') { throw "USB device $device is unavailable or unauthorized." }
    $model = Invoke-Adb $device @('shell', 'getprop', 'ro.product.model')
    $api = [int](Invoke-Adb $device @('shell', 'getprop', 'ro.build.version.sdk'))
    $features = Invoke-Adb $device @('shell', 'pm', 'list', 'features')
    $abis = ((Invoke-Adb $device @('shell', 'getprop', 'ro.product.cpu.abilist')) -join '').Split(',')
    $arm64 = $abis -contains 'arm64-v8a'
    $aware = $features -contains 'feature:android.hardware.wifi.aware'
    [pscustomobject]@{ Device = $device; Model = $model; AndroidApi = $api; WifiAware = $aware; Arm64 = $arm64 }
    if ($Run -and (!$aware -or !$arm64 -or $api -lt 29)) { throw "$model does not meet the Wi-Fi Aware, ARM64 and Android API requirements." }
}
if (!$Run) { return }

if (!$A -or !$B -or !$C -or !$Apk) { throw 'Run mode requires distinct USB devices A, B and C and the meshtriplet APK.' }
$apkPath = (Resolve-Path -LiteralPath $Apk).Path
$sdk = Split-Path -Parent (Split-Path -Parent (Resolve-Path -LiteralPath $Adb).Path)
$aapt2 = Get-ChildItem (Join-Path $sdk 'build-tools') -Filter 'aapt2.exe' -File -Recurse |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$aapt2) { throw 'Android SDK build-tools are required to identify the test APK before install.' }
$badging = & $aapt2.FullName dump badging $apkPath
if ($LASTEXITCODE -ne 0 -or !( $badging -match "^package: name='$([regex]::Escape($app))'")) {
    throw 'The APK must use the dedicated org.ghost.app.meshtriplet package.'
}
"APK SHA-256: $((Get-FileHash -LiteralPath $apkPath).Hash)"
foreach ($device in $A, $B, $C) { Assert-Isolated $device $true }
$granted = @{}
$power = @{}
$touchWifi = $false
try {
    foreach ($device in $A, $B, $C) {
        $power[$device] = (Invoke-Adb $device @('shell', 'settings', 'get', 'global', 'stay_on_while_plugged_in')) -join ''
        $null = Invoke-Adb $device @('shell', 'svc', 'power', 'stayon', 'usb')
        $null = Invoke-Adb $device @('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
        $null = Invoke-Adb $device @('install', '-r', $apkPath)
        $granted[$device] = [System.Collections.Generic.List[string]]::new()
        $permissions = @('ACCESS_COARSE_LOCATION', 'ACCESS_FINE_LOCATION', 'NEARBY_WIFI_DEVICES')
        $api = [int](Invoke-Adb $device @('shell', 'getprop', 'ro.build.version.sdk'))
        if ($api -ge 37) { $permissions += 'ACCESS_LOCAL_NETWORK' }
        $installedPerms = (Invoke-Adb $device @('shell', 'dumpsys', 'package', $app)) -join [Environment]::NewLine
        foreach ($name in $permissions) {
            if ($api -lt 33 -and $name -eq 'NEARBY_WIFI_DEVICES') { continue }
            $permission = "android.permission.$name"
            if ($installedPerms -notmatch "(?m)^\s*$([regex]::Escape($permission)): granted=true") {
                $null = Invoke-Adb $device @('shell', 'pm', 'grant', $app, $permission)
                $granted[$device].Add($permission)
            }
        }
        $active = Invoke-Gate $device @('cmd', 'mesh-fixture-activate')
        if ($active.result -notin 'ACTIVATED', 'ALREADY_ACTIVE') { throw 'Synthetic profile did not activate.' }
        Set-MeshPolicy $device 'false'
    }

    $cardA = (Invoke-Gate $A @('cmd', 'card')).card
    $cardB = (Invoke-Gate $B @('cmd', 'card')).card
    $cardC = (Invoke-Gate $C @('cmd', 'card')).card
    $ab = Get-VerifiedContact $A $cardB
    $ac = Get-VerifiedContact $A $cardC
    $ba = Get-VerifiedContact $B $cardA
    $bc = Get-VerifiedContact $B $cardC
    $ca = Get-VerifiedContact $C $cardA
    $cb = Get-VerifiedContact $C $cardB

    Install-Binding $A $B $ab $ba
    Install-Binding $B $A $ba $ab
    Install-Binding $B $C $bc $cb
    Install-Binding $C $B $cb $bc
    Install-Binding $A $C $ac $ca
    Install-Grant $A $B $ab $ba
    Install-Grant $B $A $ba $ab
    Install-Grant $B $C $bc $cb
    Install-Grant $C $B $cb $bc
    foreach ($device in $A, $B, $C) { Set-MeshPolicy $device 'true' }
    Install-Grant $A $B $ab $ba $ac
    Install-Grant $B $C $bc $cb $bc
    Set-MeshPolicy $C 'false'

    # Prepare the real DM sender with the destination's authenticated public bundle.
    $contactState = (Invoke-Gate $A @('cmd', 'mesh-forward-contact', 'card', $cardC)).establishment
    if ($contactState -ne 'ready') {
        $warmup = Invoke-Gate $A @('cmd', 'send', 'contact', $ac, 'count', '1')
        Expect $warmup['send.QUEUED'] '1' 'DM prekey lookup'
        $bundle = (Invoke-Gate $C @('cmd', 'mesh-fixture-bundle-export'))['fixture.bundle']
        $prekey = Invoke-Gate $A @('cmd', 'mesh-fixture-bundle-import', 'contact', $ac, 'bundle', $bundle)
        Expect $prekey['fixture.bundle.accepted'] 'true' 'Destination prekey import'
        $deadline = (Get-Date).AddSeconds(180)
        do {
            $null = Invoke-Gate $A @('cmd', 'mesh-forward-wake')
            $contactState = (Invoke-Gate $A @('cmd', 'mesh-forward-contact', 'card', $cardC)).establishment
            if ($contactState -eq 'ready') { break }
            Start-Sleep -Seconds 4
        } while ((Get-Date) -lt $deadline)
        Expect $contactState 'ready' 'A-to-C DM sender state'
    }

    $touchWifi = $true
    Set-Wifi $C $false
    Assert-Isolated $A $true
    Assert-Isolated $B $true
    Assert-Isolated $C $false

    $tag = [Guid]::NewGuid().ToString('N').Substring(0, 16)
    $message = Invoke-Gate $A @('cmd', 'mesh-forward-enqueue', 'contact', $ac, 'tag', $tag)
    $object = $message.object
    if ($object -notmatch '^[0-9a-f]{32}$' -or $message['ciphertext.hash'] -notmatch '^[0-9a-f]{64}$') {
        throw 'A did not commit a verifiable object.'
    }
    "Probe text: ghost forward $tag"
    $probe = @('object', $object, 'tag', $tag)
    $origin = @('cmd', 'mesh-forward-session', 'role', 'origin', 'contact', $ab, 'destination', $ac) + $probe
    $custody = @('cmd', 'mesh-forward-session', 'role', 'custody', 'contact', $ba, 'destination', $ba) + $probe
    $first = @(Invoke-Hop $A $B $origin $custody)
    Expect $first[1]['queue.saved'] 'true' 'B ciphertext custody'
    Expect $first[1]['hop.count'] '0' 'Original hop count'
    Expect $first[1]['ciphertext.hash'] $message['ciphertext.hash'] 'A-to-B ciphertext digest'
    if ($RebootRelay) { 'PASS A to B, ciphertext committed before reboot' }

    Assert-Isolated $C $false
    $before = Invoke-Gate $C (@('cmd', 'mesh-forward-observe', 'contact', $ca) + $probe)
    Expect $before['incoming.copies'] '0' 'C before forwarding'
    Set-Wifi $A $false
    if ($RebootRelay) {
        Set-Wifi $B $false
        Assert-Isolated $A $false
        Assert-Isolated $C $false
        Restart-Relay $B
    } else {
        $null = Invoke-Adb $B @('shell', 'am', 'force-stop', $app)
    }
    $saved = Invoke-Gate $B (@('cmd', 'mesh-forward-observe', 'contact', $ba) + $probe)
    Expect $saved['queue.saved'] 'true' 'B ciphertext after restart'
    Expect $saved['ciphertext.hash'] $message['ciphertext.hash'] 'Durable ciphertext digest'
    if ($RebootRelay) {
        'PASS B retained the same ciphertext after a full Android reboot'
        Set-Wifi $B $true
    } else {
        'PASS A to B, with durable ciphertext after a process restart'
    }

    Set-Wifi $C $true
    Assert-Isolated $A $false
    Assert-Isolated $B $true
    Assert-Isolated $C $true
    $forward = @('cmd', 'mesh-forward-session', 'role', 'forward', 'contact', $bc, 'destination', $ba) + $probe
    $recipient = @('cmd', 'mesh-forward-session', 'role', 'recipient', 'contact', $cb, 'destination', $ca) + $probe
    $second = @(Invoke-Hop $B $C $forward $recipient)
    Expect $second[0]['delivery.receipt'] 'true' 'B received the signed C acknowledgement'
    Expect $second[0]['queue.saved'] 'false' 'B removed the confirmed ciphertext'
    Expect $second[1]['incoming.copies'] '1' 'C exact DM count'
    Expect $second[1]['ciphertext.hash'] $message['ciphertext.hash'] 'A-to-C ciphertext digest'
    Assert-Isolated $A $false
    Assert-Isolated $B $true
    Assert-Isolated $C $true
    'PASS B to C, exact DM received once and signed confirmation verified on B'
} finally {
    if ($touchWifi) {
        $wifiDevices = if ($RebootRelay) { @($A, $B, $C) } else { @($A, $C) }
        foreach ($device in $wifiDevices) {
            try { Set-Wifi $device $true } catch { Write-Warning $_ }
        }
    }
    foreach ($device in $power.Keys) {
        try {
            if ($power[$device] -eq 'null') {
                $null = Invoke-Adb $device @('shell', 'settings', 'delete', 'global', 'stay_on_while_plugged_in')
            } else {
                $null = Invoke-Adb $device @('shell', 'settings', 'put', 'global', 'stay_on_while_plugged_in', $power[$device])
            }
        } catch { Write-Warning $_ }
    }
    foreach ($device in $granted.Keys) {
        foreach ($permission in $granted[$device]) {
            try { $null = Invoke-Adb $device @('shell', 'pm', 'revoke', $app, $permission) } catch { Write-Warning $_ }
        }
    }
}
