"""Linux 專屬保護：對端 UID、鎖定記憶體、不可傾印、檔案權限與程序回收（T02、T03、T10、T17）。"""

import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest

if sys.platform != "linux":
    pytest.skip("只在 Linux 執行", allow_module_level=True)

import resource

from e2e import Admin, body, calls, children, client, wait_for

from llm_gateway.devtools.stack import DevStack
from llm_gateway.policy import PolicyError, check_permissions
from llm_gateway.proxy import secure_memory


@pytest.fixture(scope="module")
def stack(tmp_path_factory, new_db):
    s = DevStack(tmp_path_factory.mktemp("uds"), owner_dsn=new_db(), uds=True)
    s.up()
    yield s
    s.down()


def in_child(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)


def test_locked_buffer_is_locked_and_excluded_from_dumps():
    with secure_memory.LockedBuffer(True) as b:
        smaps = Path("/proc/self/smaps").read_text()
        blocks = [x for x in smaps.split("VmFlags:")[1:] if " lo" in x.split("\n")[0]]
        assert b.locked and any(" dd" in x.split("\n")[0] for x in blocks)
        b.view[:3] = b"abc"
        b.wipe()
        assert b.view[:3] == b"\0\0\0"


def test_mlock_failure_blocks_startup():
    p = in_child(
        "import resource; resource.setrlimit(resource.RLIMIT_MEMLOCK,(0,0))\n"
        "from llm_gateway.proxy import secure_memory as m\n"
        "try: m.self_check(True)\n"
        "except m.SecureMemoryError as e: print('refused', e)"
    )
    if os.geteuid() == 0:
        pytest.skip("root 不受 RLIMIT_MEMLOCK 限制")
    assert p.stdout.strip() == "refused mlock"


def test_harden_disables_dump():
    p = in_child(
        "import resource\nfrom llm_gateway.proxy import secure_memory as m\nm.harden_process(True, True)\n"
        "print(m._libc().prctl(3,0,0,0,0), resource.getrlimit(resource.RLIMIT_CORE)[0])"
    )
    assert p.stdout.split() == ["0", "0"], p.stderr


def test_worker_process_is_protected_and_reaped(stack):
    """請求進行中：子程序不可讀記憶體、命令列與環境沒有金鑰；結束後無殭屍。"""
    key = Admin(stack, "admin").key()

    def go():
        with client(stack, key) as c:
            c.post("chat/completions", json=body("[[slow]]"))

    t = threading.Thread(target=go)
    before = calls(stack)
    t.start()
    wait_for(lambda: calls(stack) == before + 1)
    pids = children(stack)
    assert len(pids) == 1
    proc = Path(f"/proc/{pids[0]}")
    assert "SYNTH" not in proc.joinpath("cmdline").read_text()
    if os.geteuid() != 0:
        for name in ("mem", "environ", "maps"):
            with pytest.raises(PermissionError):
                (proc / name).read_bytes()
    assert re.search(r"Max core file size\s+0\s+0", proc.joinpath("limits").read_text())
    t.join()
    wait_for(lambda: not children(stack), 5)
    parent = stack.procs["proxy"].pid
    stats = [p.read_text().rsplit(")", 1)[1].split() for p in Path("/proc").glob("[0-9]*/stat") if p.exists()]
    assert not [s for s in stats if s[0] == "Z" and int(s[1]) == parent]


def test_worker_dies_with_manager(stack):
    key = Admin(stack, "manager").key()

    def go():
        with client(stack, key) as c:
            c.post("chat/completions", json=body("[[slow]]"))

    t = threading.Thread(target=go)
    before = calls(stack)
    t.start()
    wait_for(lambda: calls(stack) == before + 1)
    pids = children(stack)
    os.kill(stack.procs["proxy"].pid, signal.SIGKILL)
    wait_for(lambda: not any(Path(f"/proc/{p}").exists() for p in pids), 5)
    stack.stop("proxy")
    t.join(20)
    stack.start("proxy")


def test_socket_mode_and_peer_uid(stack):
    sock = stack.root / "run" / "proxy.sock"
    assert sock.stat().st_mode & 0o777 == 0o660
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(sock)), base_url="http://proxy") as c:
        assert c.get("/health").status_code == 200
        stack.stop("proxy")
        stack.start("proxy", ALLOWED_PEER_UIDS=str(os.getuid() + 1))
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(sock)), base_url="http://proxy") as c:
        try:
            refused = c.get("/health").status_code == 403
        except httpx.HTTPError:
            refused = True
    stack.stop("proxy")
    stack.start("proxy")
    assert refused


def test_policy_permissions(tmp_path):
    f = tmp_path / "security_policy.yaml"
    f.write_text("x")
    with pytest.raises(PolicyError):
        check_permissions(f)
    link = tmp_path / "link.yaml"
    link.symlink_to(f)
    with pytest.raises(PolicyError, match="policy_symlink"):
        check_permissions(link)
    # 由外部以 root 建立的正確樣本：/ 之下、0755 目錄、0444 檔案
    ready = os.environ.get("TEST_ROOT_POLICY")
    if ready and os.geteuid() != 0:
        check_permissions(Path(ready))


def test_file_limit_is_not_a_factor():
    assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024


def test_concurrent_start_and_reap_never_loses_a_child():
    """回歸：start() 與回收並行時 waitpid 競爭，曾使請求永遠不結束。"""
    import asyncio

    from llm_gateway.proxy.manager import Worker

    async def one(gate, i):
        async with gate:
            w = Worker(f"req_{i}")
            await w.start({"request_id": f"req_{i}", "secure_memory_required": False})
            while await w.receive(20) is not None:
                pass
            return await w.close(5)

    async def main():
        gate = asyncio.Semaphore(12)
        return await asyncio.gather(*(one(gate, i) for i in range(150)))

    assert set(asyncio.run(main())) == {"exited"}
