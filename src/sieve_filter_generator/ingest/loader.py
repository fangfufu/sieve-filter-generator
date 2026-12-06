"""Local corpus loaders for .eml directories, Maildir, and mbox files."""

from __future__ import annotations

import mailbox
import threading
from collections.abc import Callable
from pathlib import Path

from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    NormalisedMessage,
    normalise_email_bytes,
)

ProgressCallback = Callable[[int, int, str], None]


def _is_maildir(path: Path) -> bool:
    return (path / "cur").is_dir() and (path / "new").is_dir()


def _iter_eml_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for item in sorted(root.rglob("*")):
        if item.is_file() and not item.name.startswith("."):
            files.append(item)
    return files


def load_local_corpus(
    paths: list[str | Path],
    *,
    label: CorpusLabel,
    include_body: bool = True,
    limit: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[NormalisedMessage]:
    """Load messages from .eml directories, Maildirs, or mbox files."""
    messages: list[NormalisedMessage] = []
    for raw_path in paths:
        if cancel_event is not None and cancel_event.is_set():
            break
        path = Path(raw_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Corpus path not found: {path}")

        if path.is_file():
            # Treat single .eml file directly or mbox archive.
            if path.suffix.lower() == ".eml":
                raw = path.read_bytes()
                messages.append(
                    normalise_email_bytes(
                        raw,
                        uid=str(path),
                        label=label,
                        source=str(path),
                        include_body=include_body,
                    )
                )
            else:
                mbox = mailbox.mbox(path)
                try:
                    total = len(mbox)
                    for idx, key in enumerate(mbox.keys()):
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        if limit is not None and len(messages) >= limit:
                            break
                        raw = mbox.get_bytes(key)
                        messages.append(
                            normalise_email_bytes(
                                raw,
                                uid=f"{path}#{key}",
                                label=label,
                                source=str(path),
                                include_body=include_body,
                            )
                        )
                        if progress_cb is not None:
                            progress_cb(idx + 1, total, str(path.name))
                finally:
                    mbox.close()
        elif _is_maildir(path):
            mdir = mailbox.Maildir(path, create=False)
            try:
                keys = list(mdir.keys())
                total = len(keys)
                for idx, key in enumerate(keys):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if limit is not None and len(messages) >= limit:
                        break
                    raw = mdir.get_bytes(key)
                    messages.append(
                        normalise_email_bytes(
                            raw,
                            uid=f"{path}#{key}",
                            label=label,
                            source=str(path),
                            include_body=include_body,
                        )
                    )
                    if progress_cb is not None:
                        progress_cb(idx + 1, total, str(path.name))
            finally:
                mdir.close()
        elif path.is_dir():
            eml_files = _iter_eml_files(path)
            total = len(eml_files)
            for idx, file_path in enumerate(eml_files):
                if cancel_event is not None and cancel_event.is_set():
                    break
                if limit is not None and len(messages) >= limit:
                    break
                raw = file_path.read_bytes()
                messages.append(
                    normalise_email_bytes(
                        raw,
                        uid=str(file_path),
                        label=label,
                        source=str(path),
                        include_body=include_body,
                    )
                )
                if progress_cb is not None:
                    progress_cb(idx + 1, total, str(path.name))

        if limit is not None and len(messages) >= limit:
            break

    return messages
