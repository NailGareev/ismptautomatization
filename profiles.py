import base64
import ctypes
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4


class ProfileError(Exception):
    pass


class DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def windows_password_data(data, *, protect):
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    transform = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    description = wintypes.LPCWSTR if protect else ctypes.POINTER(wintypes.LPWSTR)
    transform.argtypes = [
        ctypes.POINTER(DataBlob), description, ctypes.POINTER(DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob),
    ]
    transform.restype = wintypes.BOOL

    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    incoming = DataBlob(len(data), buffer)
    outgoing = DataBlob()
    try:
        ui_forbidden = 0x1
        if not transform(ctypes.byref(incoming), None, None, None, None, ui_forbidden, ctypes.byref(outgoing)):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(outgoing.data, outgoing.size)
    finally:
        ctypes.memset(buffer, 0, len(data))
        if outgoing.data:
            ctypes.memset(outgoing.data, 0, outgoing.size)
            kernel32.LocalFree(outgoing.data)


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    key_path: str
    password_blob: str = field(repr=False)

    def password(self):
        try:
            encrypted = base64.b64decode(self.password_blob, validate=True)
            return windows_password_data(encrypted, protect=False).decode("utf-8")
        except (OSError, ValueError) as error:
            raise ProfileError("Windows не смогла открыть сохранённый пароль. Введите его заново в профиле.") from error


class ProfileStore:
    def __init__(self, path=None):
        local_data = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
        self.path = Path(path) if path is not None else local_data / "IS-MPT-Signer/profiles.json"
        self.profiles = self.load()

    def load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as error:
            raise ProfileError("Не удалось прочитать сохранённые профили.") from error

        try:
            if data["version"] != 1 or not isinstance(data["profiles"], list):
                raise ValueError()
            profiles = [Profile(**entry) for entry in data["profiles"]]
            if any(not all(isinstance(value, str) and value for value in asdict(profile).values())
                   for profile in profiles):
                raise ValueError()
            if len({profile.id for profile in profiles}) != len(profiles):
                raise ValueError()
        except (KeyError, TypeError, ValueError) as error:
            raise ProfileError("Файл сохранённых профилей имеет неизвестный формат.") from error
        return profiles

    def save(self, name, key_path, password, previous=None):
        name = name.strip()
        if not name or len(name) > 80:
            raise ProfileError("Введите название профиля длиной до 80 символов.")
        if any(profile.name.casefold() == name.casefold() and profile != previous for profile in self.profiles):
            raise ProfileError("Профиль с таким названием уже есть.")
        path = Path(key_path.strip().strip('"')).expanduser()
        if path.suffix.lower() != ".p12" or not path.is_file():
            raise ProfileError("Выберите существующий файл ЭЦП с расширением .p12.")
        try:
            resolved = str(path.resolve())
        except OSError as error:
            raise ProfileError("Не удалось открыть путь к файлу ЭЦП.") from error

        if password:
            try:
                encrypted = windows_password_data(password.encode("utf-8"), protect=True)
            except (OSError, UnicodeError) as error:
                raise ProfileError("Windows не смогла защитить пароль ЭЦП.") from error
            blob = base64.b64encode(encrypted).decode("ascii")
        elif previous and Path(previous.key_path) == Path(resolved):
            blob = previous.password_blob
        else:
            raise ProfileError("Введите пароль для выбранного ключа ЭЦП.")

        profile = Profile(previous.id if previous else uuid4().hex, name, resolved, blob)
        if previous:
            updated = [profile if item.id == previous.id else item for item in self.profiles]
        else:
            updated = [*self.profiles, profile]
        self.write(updated)
        return profile

    def remove(self, profile):
        self.write([item for item in self.profiles if item.id != profile.id])

    def write(self, updated):
        temporary = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, suffix=".tmp", delete=False,
            ) as file:
                temporary = Path(file.name)
                json.dump({"version": 1, "profiles": [asdict(profile) for profile in updated]},
                          file, ensure_ascii=False, indent=2)
                file.write("\n")
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
        except OSError as error:
            raise ProfileError("Не удалось сохранить профили на этом компьютере.") from error
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        self.profiles = updated
