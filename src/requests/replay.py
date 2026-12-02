"""
requests.replay
~~~~~~~~~~~~~~~

Replayable spooling request bodies.

Streaming request bodies (generators, iterators and one-shot read streams)
can only be consumed once. When a request is answered with a ``307``/``308``
redirect -- or when a send has to be retried -- the same body must be sent
again from the beginning. :class:`ReplayableBody` wraps such a source and
tees every chunk handed to the transport into a spool:

* small bodies are retained in memory;
* once the spool grows past ``spool_threshold`` it rolls over to a
  temporary file, so memory usage stays bounded;
* the complete recording is replayed from the start on redirect or retry.

If the recording grows beyond ``max_replay_size`` replay is refused
explicitly with :class:`~requests.exceptions.UnrewindableBodyError` instead
of silently sending an empty or truncated body.

A *generation* identifies a recording pass. When a send is interrupted by a
timeout or cancellation after only part of the body went out, the current
generation is invalidated and its partial spool is discarded; a later
attempt cannot mistake the half-written buffer for a complete body.

The spool and its temporary file are closed by the owning
:class:`~requests.Session` once the response chain has been fully received.
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
from collections.abc import Generator, Iterator
from typing import IO, TYPE_CHECKING, Any

from .exceptions import UnrewindableBodyError

if TYPE_CHECKING:
    from .models import PreparedRequest

#: Bodies no larger than this many bytes are kept in memory. Larger
#: recordings roll over to a temporary file.
SPOOL_THRESHOLD: int = 1 * 1024 * 1024

#: Hard upper bound (in bytes) for a recording that may be replayed.
#: ``None`` means the spool may grow onto disk without a fixed limit.
MAX_REPLAY_SIZE: int | None = None

_STATE_NEW = "new"
_STATE_RECORDING = "recording"
_STATE_RECORDED = "recorded"
_STATE_REPLAYING = "replaying"
_STATE_INVALID = "invalid"
_STATE_CLOSED = "closed"


def _coerce_bytes(chunk: Any) -> bytes:
    """Normalize a yielded body chunk to bytes for the spool."""
    if isinstance(chunk, bytes):
        return chunk
    if isinstance(chunk, str):
        # urllib3 encodes str chunks as UTF-8 on the wire.
        return chunk.encode("utf-8")
    return bytes(chunk)


class _Spool:
    """Byte spool that starts in memory and rolls over to a temp file."""

    def __init__(self, threshold: int) -> None:
        self.threshold = max(0, threshold)
        self._file: IO[bytes] = io.BytesIO()
        self.on_disk = False
        self.size = 0

    def write(self, data: bytes) -> int:
        written = self._file.write(data)
        self.size += written
        if not self.on_disk and self.size > self.threshold:
            self._rollover()
        return written

    def _rollover(self) -> None:
        if isinstance(self._file, io.BytesIO):
            contents = self._file.getvalue()
        else:
            self._file.seek(0)
            contents = self._file.read()
        self._file.close()
        temporary = tempfile.TemporaryFile(mode="w+b")
        temporary.write(contents)
        # Keep the write pointer at the end so subsequent writes append.
        self._file = temporary
        self.on_disk = True

    def read(self, size: int = -1) -> bytes:
        return self._file.read(size)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def close(self) -> None:
        self._file.close()


class ReplayableBody:
    """File-like, replayable wrapper around a one-shot request body source.

    The first send pulls chunks from ``source``, forwards them unchanged
    (as bytes) to the transport and records a copy in the spool. After the
    source is exhausted the recording is complete; :meth:`replay` (or a
    zero ``seek``) rewinds the spool so the next send delivers the full
    body again.
    """

    def __init__(
        self,
        source: Any,
        spool_threshold: int | None = None,
        max_replay_size: int | None = None,
    ) -> None:
        self._source = source
        self._spool_threshold = (
            SPOOL_THRESHOLD if spool_threshold is None else spool_threshold
        )
        self._max_replay_size = (
            MAX_REPLAY_SIZE if max_replay_size is None else max_replay_size
        )
        self._spool = _Spool(self._spool_threshold)
        self._source_iterator: Iterator[Any] | None = None
        self._state = _STATE_NEW
        self._generation = 0
        self._recorded_size = 0
        self._replay_allowed = (
            self._max_replay_size is None or self._max_replay_size >= 0
        )

    @property
    def generation(self) -> int:
        """Generation of the current/most recent recording pass."""
        return self._generation

    @property
    def recorded_size(self) -> int:
        """Number of bytes recorded for the current generation."""
        return self._recorded_size

    @property
    def spooled_to_disk(self) -> bool:
        """Whether the recording has rolled over onto a temporary file."""
        return self._spool.on_disk

    @property
    def replayable(self) -> bool:
        """Whether a complete, within-limit recording is available."""
        return (
            self._state in (_STATE_RECORDED, _STATE_REPLAYING) and self._replay_allowed
        )

    def configure(
        self,
        spool_threshold: int | None = None,
        max_replay_size: int | None = None,
    ) -> None:
        """Override spool limits before the first recording starts."""
        if self._state != _STATE_NEW:
            return
        if spool_threshold is not None:
            self._spool_threshold = spool_threshold
            self._spool.threshold = max(0, spool_threshold)
        if max_replay_size is not None:
            self._max_replay_size = max_replay_size
            self._replay_allowed = max_replay_size >= 0

    def _start_recording(self) -> None:
        self._generation += 1
        self._state = _STATE_RECORDING
        self._recorded_size = 0
        self._replay_allowed = (
            self._max_replay_size is None or self._max_replay_size >= 0
        )
        self._spool.close()
        self._spool = _Spool(self._spool_threshold)
        self._source_iterator = None

    def _pull_source_chunk(self, size: int) -> Any:
        read = getattr(self._source, "read", None)
        if callable(read):
            return read(size if size > 0 else -1)
        if self._source_iterator is None:
            self._source_iterator = iter(self._source)
        try:
            return next(self._source_iterator)
        except StopIteration:
            return b""

    def read(self, size: int = -1) -> bytes:
        """Read the next chunk for the transport.

        During the first pass chunks are pulled from the original source
        and tee'd into the spool. After a rewind (or a second send) chunks
        are served from the recorded spool.
        """
        if self._state == _STATE_CLOSED:
            raise ValueError("read from a closed ReplayableBody")
        if self._state == _STATE_INVALID:
            raise UnrewindableBodyError(
                "The request body send was interrupted after only part of "
                "the body had been written; its recording was invalidated "
                "by generation and the one-shot body cannot be replayed."
            )

        if self._state == _STATE_REPLAYING:
            return self._spool.read(size)

        if self._state == _STATE_RECORDED:
            # A second consumer (e.g. an adapter retry) without an explicit
            # rewind gets the complete recording from its start.
            self._spool.seek(0, os.SEEK_SET)
            self._state = _STATE_REPLAYING
            return self._spool.read(size)

        if self._state == _STATE_NEW:
            self._start_recording()

        chunk = self._pull_source_chunk(size)
        if not chunk:
            self._state = _STATE_RECORDED
            return b""

        data = _coerce_bytes(chunk)
        self._recorded_size += len(data)
        if self._replay_allowed:
            if self._max_replay_size is None or (
                self._recorded_size <= self._max_replay_size
            ):
                self._spool.write(data)
            else:
                # The cap is exceeded: keep sending the live body but stop
                # retaining it, so replay must be refused later.
                self._replay_allowed = False
        return data

    def __iter__(self) -> Iterator[bytes]:
        while True:
            # Bounded reads so iterating the wrapper directly (or an older
            # urllib3 that iterates the body) never pulls a whole large
            # replay spool into memory at once.
            chunk = self.read(64 * 1024)
            if not chunk:
                break
            yield chunk

    def tell(self) -> int:
        """Current position used by Requests' body-position bookkeeping."""
        if self._state in (_STATE_NEW, _STATE_RECORDING):
            return self._recorded_size
        return self._spool.tell()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """Seek the replay cursor.

        A zero seek from the start (the redirect rewind point) validates
        the recording and switches to replay mode. End-relative probes
        used by :func:`requests.utils.super_len` operate on the spool
        directly.
        """
        if self._state == _STATE_CLOSED:
            raise ValueError("seek on a closed ReplayableBody")
        if self._state in (_STATE_NEW, _STATE_RECORDING):
            return self._spool.seek(offset, whence)
        if whence == os.SEEK_SET and offset == 0:
            self.replay()
            return 0
        return self._spool.seek(offset, whence)

    def replay(self) -> None:
        """Rewind to the first recorded byte so the body can be sent again."""
        if self._state == _STATE_CLOSED:
            raise UnrewindableBodyError(
                "Cannot replay request body: its spool has been closed."
            )
        if self._state == _STATE_INVALID:
            raise UnrewindableBodyError(
                "Cannot replay request body: the recording was invalidated "
                "when an earlier send was interrupted (timeout or "
                "cancellation) after only part of the body was written."
            )
        if self._state not in (_STATE_RECORDED, _STATE_REPLAYING):
            raise UnrewindableBodyError(
                "Cannot replay request body: the body has not been fully recorded yet."
            )
        if not self._replay_allowed:
            raise UnrewindableBodyError(
                f"Request body is {self._recorded_size} bytes, which exceeds "
                f"the configured replay limit of {self._max_replay_size} "
                "bytes; refusing to resend an incomplete or empty body."
            )
        self._spool.seek(0, os.SEEK_SET)
        self._state = _STATE_REPLAYING

    def before_send(self) -> None:
        """Prepare the wrapper for another adapter send attempt."""
        if self._state == _STATE_CLOSED:
            raise UnrewindableBodyError(
                "Cannot send request body again: its spool has been closed."
            )
        if self._state == _STATE_INVALID:
            raise UnrewindableBodyError(
                "Cannot send request body again: the previous attempt was "
                "interrupted mid-body and the partial recording was "
                "invalidated."
            )
        if self._state in (_STATE_RECORDED, _STATE_REPLAYING):
            # A complete recording exists: replay it from the start.
            self.replay()
        # _STATE_NEW / _STATE_RECORDING: the first pass starts (or continues)
        # pulling from the source inside read().

    def mark_interrupted(self) -> None:
        """Invalidate the current generation after a failed send attempt."""
        if self._state == _STATE_RECORDING:
            # Only a prefix of the body was recorded; discard it so the
            # half-written buffer can never be replayed as a full body.
            self._spool.close()
            self._state = _STATE_INVALID
            self._recorded_size = 0
            self._replay_allowed = False
        elif self._state == _STATE_REPLAYING:
            # The master recording is intact; a replay send was cut short,
            # so reset the cursor and keep the generation valid.
            with contextlib.suppress(OSError):
                self._spool.seek(0, os.SEEK_SET)
            self._state = _STATE_RECORDED

    @contextlib.contextmanager
    def send_attempt(self) -> Generator[ReplayableBody, None, None]:
        """Bound one adapter send and invalidate partial recordings on error."""
        self.before_send()
        try:
            yield self
        except BaseException:
            self.mark_interrupted()
            raise

    def close(self) -> None:
        """Release the spool and remove any temporary file."""
        if self._state == _STATE_CLOSED:
            return
        self._state = _STATE_CLOSED
        self._spool.close()

    def __enter__(self) -> ReplayableBody:
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


def replay_request_body(prepared_request: PreparedRequest) -> None:
    """Rewind the request body before a redirect/resend.

    :class:`ReplayableBody` instances validate their recording generation
    and size cap and raise :class:`UnrewindableBodyError` when replay is
    unsafe. Plain file-like bodies keep the historic seek-based rewind.
    """
    body = getattr(prepared_request, "body", None)
    if isinstance(body, ReplayableBody):
        body.replay()
        return

    # Imported lazily to keep the module dependency graph acyclic.
    from .utils import rewind_body

    rewind_body(prepared_request)


def close_request_body(prepared_request: PreparedRequest) -> None:
    """Close a managed replay spool attached to a prepared request."""
    body = getattr(prepared_request, "body", None)
    if isinstance(body, ReplayableBody):
        body.close()
