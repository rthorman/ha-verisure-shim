"""Private state written atomically by the shim."""

import fcntl
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path


def save_json(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(value, file, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


DEFAULT_STATE = Path("/var/lib/verisure-shim")


def site_directory(directory, alias):
    return directory if alias is None else directory / "sites" / alias


@contextmanager
def lock_state(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise ValueError(
            "state directory must be owned by the service user with mode 0700"
        )
    with (directory / "service.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(
                "another service or enrollment already owns the state directory"
            ) from None
        cookie = directory / "session.json"
        if cookie.exists() or cookie.is_symlink():
            metadata = cookie.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o077
            ):
                raise ValueError(
                    "session file must be owned by the service user with mode 0600"
                )
        yield cookie
