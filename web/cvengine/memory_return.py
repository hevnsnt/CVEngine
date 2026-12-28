"""Give freed heap memory back to the operating system from a worker's idle timer.

glibc's malloc keeps the pages of a freed block in the process when the block sat in the middle of the heap, or when a live block sits above it.
After a large feed parse those pages stay with the worker. The timer in ``cvengine/gevent_gc.py`` calls ``release()`` on every tick, so the
pages a finished task left behind go back within one tick. The other half of the fix is ``MALLOC_MMAP_THRESHOLD_`` in
``celery-entrypoint.sh``, which stops glibc from carving large buffers out of the heap at all.

``malloc_trim`` is glibc's own call. Where the C library has no such symbol (a musl or macOS host), there is nothing to give back and
``release()`` returns False.
"""
import ctypes
import functools


@functools.lru_cache(maxsize=1)
def _trimmer():
    try:
        return ctypes.CDLL("libc.so.6").malloc_trim
    except (OSError, AttributeError):
        return None


def release():
    """Ask the allocator to return the free pages it holds. True when it returned some; False where it cannot (no glibc)."""
    trim = _trimmer()
    return trim is not None and trim(0) == 1
