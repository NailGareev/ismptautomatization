param(
    [string] $JdkBin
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

    $provider = & py -X utf8 -c 'from signing import find_ncalayer; print(find_ncalayer()[1])'
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось найти криптопровайдер NCALayer.'
    }

    $classes = New-Item -ItemType Directory -Path 'build/classes' -Force
    & $javac --release 8 -cp $provider -d $classes.FullName 'IsMptCms.java'
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось собрать модуль подписи.'
    }

    $classFile = Join-Path $classes.FullName 'IsMptCms.class'
    & py -m PyInstaller --noconfirm --onefile --windowed --name IS-MPT-Signer `
        --distpath dist --workpath build/pyinstaller --specpath build/pyinstaller `
        --add-data "$classFile;." app.py
    if ($LASTEXITCODE -ne 0) {
        throw 'Не удалось собрать приложение Windows.'
    }
}
finally {
    Pop-Location
}
