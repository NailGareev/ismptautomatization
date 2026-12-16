param(
    [string] $JdkBin,
    [switch] $Portable,
    [string] $RuntimeArchive,
    [string] $NcaArchive
)

$ErrorActionPreference = 'Stop'

Push-Location -LiteralPath $PSScriptRoot
try {
    if ($JdkBin) {
        $javac = Join-Path $JdkBin 'javac.exe'
    } elseif ($env:JAVA_HOME) {
        $javac = Join-Path $env:JAVA_HOME 'bin/javac.exe'
    } else {
        $javac = (Get-Command javac.exe -ErrorAction Stop).Source
    }

    $bundle = @()
    $outputName = 'IS-MPT-Signer'
    if ($Portable) {
        $outputName = 'IS-MPT-Signer-Portable'
        $runtimeUrl = 'https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u514-b01/OpenJDK8U-jre_x64_windows_hotspot_8u514b01.zip'
        $runtimeSha256 = '24c1162da5716dc261a57544a9a97ab302f5b3bd425ebea68769a39a29af3efe'
        if (-not $RuntimeArchive) {
            New-Item -ItemType Directory -Path 'build' -Force | Out-Null
            $RuntimeArchive = 'build/temurin-8u514-windows-x64.zip'
            if (-not (Test-Path -LiteralPath $RuntimeArchive)) {
                $download = "$RuntimeArchive.download"
                Invoke-WebRequest -Uri $runtimeUrl -TimeoutSec 120 -OutFile $download
                if ((Get-FileHash -Algorithm SHA256 -LiteralPath $download).Hash -ne $runtimeSha256) {
                    throw 'Контрольная сумма загруженной Java не совпадает.'
                }
                Move-Item -LiteralPath $download -Destination $RuntimeArchive
            }
        }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $RuntimeArchive).Hash -ne $runtimeSha256) {
            throw 'Контрольная сумма архива Java не совпадает.'
        }
        Expand-Archive -LiteralPath $RuntimeArchive -DestinationPath 'build/portable-runtime' -Force
        $runtime = (Resolve-Path -LiteralPath 'build/portable-runtime/jdk8u514-b01-jre').Path
        $bundle = @('--add-data', "$runtime;runtime")
        $providerArguments = @('build/nca-provider')
        if ($NcaArchive) {
            $providerArguments += @('--archive', $NcaArchive)
        }
        $provider = & py -X utf8 -m signer_runtime @providerArguments
    } else {
        $provider = & py -X utf8 -c 'from signing import find_ncalayer; print(find_ncalayer()[1])'
    }
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось найти криптопровайдер NCALayer.'
    }

    $classes = New-Item -ItemType Directory -Path 'build/classes' -Force
    & $javac --release 8 -cp $provider -d $classes.FullName 'IsMptCms.java'
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось собрать модуль подписи.'
    }

    $classFile = Join-Path $classes.FullName 'IsMptCms.class'
    & py -m PyInstaller --noconfirm --onefile --windowed --name $outputName `
        --distpath dist --workpath build/pyinstaller --specpath build/pyinstaller `
        --add-data "$classFile;." @bundle app.py
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось собрать приложение Windows.'
    }
}
finally {
    Pop-Location
}
