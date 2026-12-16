from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from profiles import ProfileError
from signing import BatchResult, IsMpt, LocalSigner, SigningError, sign_batch


@dataclass(frozen=True)
class SigningTask:
    name: str
    key_path: Path
    get_password: Callable[[], str] = field(repr=False)


@dataclass(frozen=True)
class ProfileOutcome:
    name: str
    result: BatchResult | None = None
    error: str = ""

    @property
    def has_problem(self):
        return self.result is None or bool(self.result.errors)


def run_profile(task, emit):
    signer = None
    try:
        if not task.key_path.is_file():
            raise ProfileError("Файл ключа не найден. Укажите путь к файлу ЭЦП.")
        signer = LocalSigner(task.key_path, task.get_password())
        return ProfileOutcome(task.name, result=sign_batch(IsMpt(signer), emit))
    except (ProfileError, SigningError) as error:
        return ProfileOutcome(task.name, error=str(error))
    except Exception:
        return ProfileOutcome(
            task.name, error="Не удалось подтвердить результат. Проверьте статусы во входящих ИС МПТ.",
        )
    finally:
        if signer is not None:
            try:
                signer.close()
            except OSError:
                pass


def run_signing_queue(tasks, emit):
    outcomes = []
    for index, task in enumerate(tasks, start=1):
        emit("profile", (index, len(tasks), task.name))
        outcome = run_profile(task, emit)
        outcomes.append(outcome)
        emit("profile_done", outcome)
    emit("done", tuple(outcomes))
