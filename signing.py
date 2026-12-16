import base64
from dataclasses import dataclass
from http.client import HTTPException
import json
import os
from pathlib import Path
from queue import Empty, Queue
import subprocess
from threading import Thread
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from signer_runtime import RuntimeSetupError, prepare_provider


API_ROOT = "https://elk.prod.markirovka.ismet.kz/api/v3/true-api"
AWAITING = 3
SIGNED = 4
TRANSFER_ACT = 1000


class SigningError(Exception):
    pass


class LocalSigningError(SigningError):
    pass


class ApiError(SigningError):
    def __init__(self, action, status):
        super().__init__(f"{action} · ответ ИС МПТ HTTP {status}")
        self.status = status


def find_ncalayer():
    java = None
    for variable, suffix in (
        ("ProgramW6432", ""), ("ProgramFiles", ""), ("ProgramFiles(x86)", ""),
        ("LOCALAPPDATA", "Programs"),
    ):
        if variable in os.environ:
            candidate = Path(os.environ[variable]) / suffix / "NCALayer/jre/bin/java.exe"
            if candidate.is_file():
                java = candidate
                break
    if java is None:
        raise SigningError("Не найдена Java из установки NCALayer. Установите NCALayer в стандартную папку.")
    cache = Path(os.environ.get("APPDATA", "")) / "NCALayer" / "ncalayer-cache"
    bundles = sorted(cache.glob("bundle*/version*/bundle.jar"), key=lambda path: path.stat().st_mtime, reverse=True)
    for bundle in bundles:
        try:
            with ZipFile(bundle) as archive:
                archive.getinfo("kz/gov/pki/kalkan/jce/provider/KalkanProvider.class")
                return java, bundle
        except (BadZipFile, KeyError, OSError):
            continue
    raise SigningError("Не найден криптопровайдер NCALayer. Запустите NCALayer один раз, чтобы загрузить его модули.")


class LocalSigner:
    def __init__(self, key_path, password):
        application = Path(__file__).resolve().parent
        portable_java = application / "runtime/bin/java.exe"
        if portable_java.is_file():
            java = portable_java
            try:
                provider = prepare_provider()
            except RuntimeSetupError as error:
                raise LocalSigningError(str(error)) from error
        else:
            java, provider = find_ncalayer()
        classpath = os.pathsep.join((str(application), str(provider)))
        environment = os.environ.copy()
        for variable in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"):
            environment.pop(variable, None)
        self.responses = Queue()
        self.process = subprocess.Popen(
            [str(java), "-cp", classpath, "IsMptCms"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, env=environment,
        )
        Thread(target=self._read, daemon=True).start()
        try:
            self._exchange(
                base64.b64encode(str(key_path).encode("utf-8")) + b"\n"
                + base64.b64encode(password.encode("utf-8")),
                expected=b"READY",
            )
        except Exception:
            self.close()
            raise

    def _read(self):
        for line in self.process.stdout:
            self.responses.put(line.strip())
        self.responses.put(b"")

    def _exchange(self, data, expected=None):
        try:
            self.process.stdin.write(data + b"\n")
            self.process.stdin.flush()
            result = self.responses.get(timeout=25)
        except (BrokenPipeError, Empty) as error:
            raise LocalSigningError("Локальный модуль подписи не ответил.") from error
        if result == b"ERROR KEY":
            raise SigningError("Не удалось открыть ключ ЭЦП. Проверьте файл .p12 и пароль.")
        if result == b"ERROR VALIDITY":
            raise SigningError("Сертификат ЭЦП просрочен или срок его действия ещё не начался.")
        if not result or result.startswith(b"ERROR"):
            raise LocalSigningError("Локальный модуль не смог создать подпись с этим ключом ЭЦП.")
        if expected is not None and result != expected:
            raise SigningError("Не удалось запустить локальный модуль подписи.")
        return result

    def sign(self, content, *, attached):
        mode = b"A " if attached else b"D "
        result = self._exchange(mode + base64.b64encode(content))
        try:
            valid = base64.b64decode(result, validate=True).startswith(b"0")
        except ValueError:
            valid = False
        if not valid:
            raise LocalSigningError("Локальный модуль не вернул корректную CMS-подпись.")
        return result

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        finally:
            self.process.stdout.close()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Act:
    id: str
    number: str
    status: int

    @property
    def short_number(self):
        return self.number[-6:]


class IsMpt:
    def __init__(self, signer):
        self.signer = signer
        self.token = None
        self.opener = build_opener(NoRedirect())

    def _send(self, path, action, *, body=None, content_type="application/json", authenticated=True):
        headers = {"Accept": "*/*"}
        if authenticated:
            headers["Authorization"] = "Bearer " + self.token
        if body is not None:
            headers["Content-Type"] = content_type
        request = Request(API_ROOT + path, data=body, headers=headers)
        try:
            with self.opener.open(request, timeout=25) as response:
                return response.status, response.read()
        except HTTPError as error:
            raise ApiError(action, error.code) from None
        except (URLError, HTTPException, OSError):
            raise SigningError(f"{action} · сервис не ответил или сеть недоступна") from None

    def _authorized(self, path, action, **kwargs):
        try:
            return self._send(path, action, **kwargs)
        except ApiError as error:
            if error.status != 401:
                raise
        self.login()
        return self._send(path, action, **kwargs)

    def login(self):
        action = "Вход в ИС МПТ"
        _, data = self._send("/auth/key", action, authenticated=False)
        challenge = json.loads(data)
        signature = self.signer.sign(challenge["data"].encode("utf-8"), attached=True)
        payload = json.dumps({"uuid": challenge["uuid"], "data": signature.decode("ascii")}).encode("ascii")
        _, data = self._send("/auth/simpleSignIn", action, body=payload, authenticated=False)
        response = json.loads(data)
        fields = response.values() if isinstance(response, dict) else [response]
        tokens = [value for value in fields
                  if isinstance(value, str) and value.startswith("eyJ") and value.count(".") == 2]
        if len(tokens) != 1:
            raise SigningError("ИС МПТ не вернула токен доступа. Проверьте, что сертификат привязан к кабинету.")
        self.token = tokens[0]

    def incoming(self):
        acts = {}
        seen = set()
        offset = 0
        limit = 10000
        while True:
            query = urlencode({"limit": limit, "offset": offset})
            _, data = self._authorized(f"/edo-api/incoming-documents?{query}", "Получение входящих актов")
            listing = json.loads(data)
            items = listing["items"]
            for item in items:
                act_id = str(UUID(item["id"]))
                if act_id in seen:
                    raise SigningError("ИС МПТ повторила документы при чтении списка. Запустите подписание ещё раз.")
                seen.add(act_id)
                if int(item["type"]) == TRANSFER_ACT:
                    acts[act_id] = Act(act_id, str(item["number"]), int(item["status"]))
            offset += len(items)
            count = int(listing["count"])
            if not items and offset < count:
                raise SigningError("ИС МПТ вернула неполный список входящих актов.")
            if not items or (len(items) < limit and offset >= count):
                return acts

    def approve(self, act):
        endpoint = f"/edo-api/incoming-documents/{act.id}/events/approve"
        _, encoded = self._authorized(endpoint, "Подготовка акта", body=b"", content_type="text/plain")
        try:
            title = base64.b64decode(b"".join(encoded.split()), validate=True)
            decision = ElementTree.fromstring(title).get("decision")
        except (ValueError, ElementTree.ParseError):
            raise SigningError("ИС МПТ вернула некорректный титул документа.") from None
        if decision != "APPROVE":
            raise SigningError("В титуле документа отсутствует решение о принятии.")
        signature = self.signer.sign(title, attached=False)
        status, _ = self._authorized(
            endpoint + "/signature", "Отправка подписи", body=signature, content_type="text/plain",
        )
        if status != 201:
            raise SigningError(f"Отправка подписи · неожиданный ответ HTTP {status}")


@dataclass(frozen=True)
class BatchResult:
    total: int
    confirmed: int
    errors: tuple = ()


def sign_batch(api, emit):
    emit("status", "Вход в ИС МПТ…")
    api.login()
    emit("status", "Получаю входящие акты…")
    pending = [act for act in api.incoming().values() if act.status == AWAITING]
    total = len(pending)
    if total == 0:
        return BatchResult(0, 0)

    emit("progress", (0, total, "Найдены акты, ожидающие подтверждения"))
    errors = {}
    for index, act in enumerate(pending, start=1):
        emit("progress", (index - 1, total, f"Подписываю акт № {act.short_number}…"))
        try:
            api.approve(act)
        except LocalSigningError as error:
            errors[act.id] = str(error)
            break
        except SigningError as error:
            errors[act.id] = str(error)
        emit("progress", (index, total, f"Обработано {index} из {total}"))

    emit("status", "Проверяю статусы в ИС МПТ…")
    verified = set()
    verification_error = None
    for attempt in range(4):
        try:
            current = api.incoming()
            verified = {act.id for act in pending
                        if act.id in current and current[act.id].status == SIGNED
                        and current[act.id].number == act.number}
            verification_error = None
        except SigningError as error:
            verification_error = str(error)
        if len(verified) == total:
            break
        if attempt < 3:
            time.sleep(2)
    issues = tuple(
        f"№ {act.short_number} · {errors.get(act.id) or 'Статус «Подписан получателем» ещё не подтверждён'}"
        for act in pending if act.id not in verified
    )
    if verification_error:
        issues = (f"Проверка статусов · {verification_error}",) + issues
    return BatchResult(total, len(verified), issues)
