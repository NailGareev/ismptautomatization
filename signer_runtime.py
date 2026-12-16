import hashlib
from http.client import HTTPException
from io import BytesIO
import os
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryFile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZipFile
import zlib


NCA_ARCHIVE = "https://ncl.pki.gov.kz/images/NCALayer/ncalayer.zip"
ARCHIVE_SCRIPT = "ncalayer.sh"
PROVIDER_ENTRY = "kncabundles/kalkancrypt-0.7.8.jar"
PROVIDER_SHA256 = "5588f9ae497f48f4a82ac43491376210b57fee39d33f2c0cf579eb1cedbbc4ab"
SCRIPT_SHA256 = "024c424d5e4b6a235db262e40ccf088aaee4fa6f1acb9a8aeb394c7e30bd2112"
# The deflated ncalayer.sh entry in the verified NCA archive for this release.
SCRIPT_OFFSET = 115044266
COMPRESSED_SCRIPT_SIZE = 10503885
SCRIPT_LIMIT = 15 * 1024 * 1024
ARCHIVE_LIMIT = 192 * 1024 * 1024
PROVIDER_LIMIT = 4 * 1024 * 1024


class RuntimeSetupError(Exception):
    pass


def checked_provider(script):
    with ZipFile(BytesIO(script)) as launcher:
        info = launcher.getinfo(PROVIDER_ENTRY)
        if info.file_size > PROVIDER_LIMIT:
            raise ValueError("Unexpected NCA module size")
        jar = launcher.read(info)
    if hashlib.sha256(jar).hexdigest() != PROVIDER_SHA256:
        raise ValueError("Unexpected NCA module checksum")
    return jar


def archive_provider(archive):
    with ZipFile(archive) as outer:
        entry = outer.getinfo(ARCHIVE_SCRIPT)
        if entry.file_size > SCRIPT_LIMIT:
            raise ValueError("Unexpected NCA launcher size")
        return checked_provider(outer.read(entry))


def verify_download_origin(response):
    if response.geturl() != NCA_ARCHIVE:
        raise ValueError("Unexpected download origin")


def download_provider():
    end = SCRIPT_OFFSET + COMPRESSED_SCRIPT_SIZE - 1
    request = Request(NCA_ARCHIVE, headers={"Range": f"bytes={SCRIPT_OFFSET}-{end}"})
    try:
        with urlopen(request, timeout=30) as response:
            verify_download_origin(response)
            if response.status == 206:
                compressed = response.read(COMPRESSED_SCRIPT_SIZE + 1)
                inflater = zlib.decompressobj(-zlib.MAX_WBITS)
                script = inflater.decompress(compressed, SCRIPT_LIMIT)
                if inflater.eof and hashlib.sha256(script).hexdigest() == SCRIPT_SHA256:
                    return checked_provider(script)
    except (HTTPError, ValueError, zlib.error, BadZipFile, KeyError):
        pass

    with urlopen(NCA_ARCHIVE, timeout=30) as response, TemporaryFile() as archive:
        verify_download_origin(response)
        remaining = ARCHIVE_LIMIT
        while chunk := response.read(1024 * 1024):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("Unexpected NCA archive size")
            archive.write(chunk)
        archive.seek(0)
        return archive_provider(archive)


def prepare_provider(directory=None, *, archive=None):
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
    directory = Path(directory) if directory else local / "IS-MPT-Signer/crypto"
    destination = directory / Path(PROVIDER_ENTRY).name
    temporary = None
    try:
        if destination.is_file() and destination.stat().st_size <= PROVIDER_LIMIT:
            if hashlib.sha256(destination.read_bytes()).hexdigest() == PROVIDER_SHA256:
                return destination
        jar = archive_provider(archive) if archive else download_provider()
        directory.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=directory, suffix=".tmp", delete=False) as file:
            temporary = Path(file.name)
            file.write(jar)
        temporary.replace(destination)
        return destination
    except (URLError, HTTPException, OSError, BadZipFile, KeyError, ValueError, zlib.error) as error:
        raise RuntimeSetupError(
            "Не удалось загрузить проверенный модуль подписи с ncl.pki.gov.kz. Проверьте доступ к сайту и повторите запуск.",
        ) from error
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--archive", type=Path)
    options = parser.parse_args()
    print(prepare_provider(options.directory, archive=options.archive))
