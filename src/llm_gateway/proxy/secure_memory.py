"""鎖定且不可傾印的匿名頁面（PRD 4.2）。

只涵蓋本模組控制的緩衝區。httpx、TLS 與 JSON 解碼仍可能留下副本，因此以程序退出縮短存活時間。
"""

from __future__ import annotations

import ctypes
import mmap
import sys

PAGE = 4096
PR_SET_PDEATHSIG = 1
PR_SET_DUMPABLE = 4
PR_GET_DUMPABLE = 3
SUPPORTED = sys.platform == "linux"


class SecureMemoryError(RuntimeError):
    pass


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def harden_process(required: bool, die_with_parent: bool = False) -> None:
    """停用核心傾印與 ptrace 附掛；子程序另外隨父程序終止。"""
    if not SUPPORTED:
        if required:
            raise SecureMemoryError("unsupported platform")
        return
    import resource
    import signal

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = _libc()
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 or libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise SecureMemoryError("dumpable")
    if die_with_parent and libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        raise SecureMemoryError("pdeathsig")


class LockedBuffer:
    def __init__(self, required: bool, size: int = PAGE):
        self._mm = mmap.mmap(-1, size)
        self.locked = False
        if SUPPORTED:
            anchor = ctypes.c_char.from_buffer(self._mm)
            address = ctypes.addressof(anchor)
            del anchor
            libc = _libc()
            if libc.mlock(ctypes.c_void_p(address), ctypes.c_size_t(size)) == 0:
                self._mm.madvise(mmap.MADV_DONTDUMP)
                self.locked = True
        if required and not self.locked:
            self._mm.close()
            raise SecureMemoryError("mlock")

    @property
    def view(self) -> mmap.mmap:
        return self._mm

    def wipe(self) -> None:
        self._mm[:] = bytes(len(self._mm))

    def close(self) -> None:
        self.wipe()
        self._mm.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def self_check(required: bool) -> None:
    """啟動自檢；失敗時代理管理程序不得就緒。"""
    with LockedBuffer(required) as b:
        b.view[:4] = b"test"
