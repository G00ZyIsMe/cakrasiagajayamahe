"""CAKRA-57: test scripts remove their temp data again.

    PYTHONPATH=. python3 server/core/tests/test_cakra57_tmpdirs.py
"""
from __future__ import annotations

import glob
import os
import re
import signal
import subprocess
import sys
import time
import traceback

try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import run_case, tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import run_case, tmpdir  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def _child(code: str, keep: bool = False, wait: bool = True):
    env = {k: v for k, v in os.environ.items() if k != "CAKRA_KEEP_TEST_DATA"}
    if keep:
        env["CAKRA_KEEP_TEST_DATA"] = "1"
    pre = "import sys; sys.path.insert(0, %r)\nfrom _tmpdirs import tmpdir, run_case\n" % HERE
    p = subprocess.Popen([sys.executable, "-c", pre + code], env=env,
                         stdout=subprocess.PIPE, text=True)
    if not wait:
        return p
    out, _ = p.communicate(timeout=60)
    return p.returncode, out.strip().splitlines()


def test_removed_at_exit() -> None:
    rc, out = _child("d = tmpdir(prefix='cakra57-a-'); open(d + '/f', 'w').write('x'); print(d)")
    assert rc == 0 and out and out[0].startswith("/"), out
    assert not os.path.exists(out[0]), "dir left behind"


def test_removed_after_failure_and_sys_exit() -> None:
    rc, out = _child("d = tmpdir(prefix='cakra57-b-'); print(d, flush=True); raise SystemExit(3)")
    assert rc == 3 and not os.path.exists(out[0]), out


def test_keep_flag_keeps_data() -> None:
    rc, out = _child("print(tmpdir(prefix='cakra57-c-'))", keep=True)
    try:
        assert rc == 0 and os.path.isdir(out[0]), "CAKRA_KEEP_TEST_DATA=1 must keep the dir"
    finally:
        __import__("shutil").rmtree(out[0], ignore_errors=True)


def test_sigterm_from_timeout_still_cleans() -> None:
    p = _child("import time\nprint(tmpdir(prefix='cakra57-d-'), flush=True)\ntime.sleep(60)",
               wait=False)
    path = p.stdout.readline().strip()
    assert os.path.isdir(path), path
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=30)
    p.stdout.close()
    assert not os.path.exists(path), "SIGTERM left the dir behind"


def test_run_case_removes_only_its_own_dirs() -> None:
    outer = tmpdir(prefix="cakra57-e-")
    seen = []
    run_case(lambda: seen.append(tmpdir(prefix="cakra57-f-")))
    assert not os.path.exists(seen[0]) and os.path.isdir(outer)
    try:
        run_case(lambda: (seen.append(tmpdir(prefix="cakra57-g-")), 1 / 0))
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("exception must pass through")
    assert not os.path.exists(seen[1]) and os.path.isdir(outer)
    assert run_case(lambda: 42) == 42


def test_forked_child_does_not_remove_parent_dirs() -> None:
    d = tmpdir(prefix="cakra57-h-")
    pid = os.fork()
    if pid == 0:  # the exit cleanup runs in the child too; it must leave d alone
        try:
            run_case(lambda: None)
            sys.modules[tmpdir.__module__]._cleanup_all()
        finally:
            os._exit(0)
    os.waitpid(pid, 0)
    assert os.path.isdir(d), "a child process removed the parent's dir"


def test_every_test_module_uses_the_helper() -> None:
    bad = []
    for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
        src = open(path, encoding="utf-8").read()
        if re.search(r"tempfile\.(mkdtemp|mkstemp)\(|NamedTemporaryFile\([^)]*delete=False", src):
            bad.append(os.path.basename(path))
    assert not bad, "use _tmpdirs.tmpdir instead: %s" % bad


def test_helper_does_not_load_server_package() -> None:
    rc, out = _child("import sys; print('server' in sys.modules)")
    assert rc == 0 and out == ["False"], out


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        t = time.time()
        try:
            run_case(fn)
            print("PASS", name, "%.1fs" % (time.time() - t))
        except Exception:  # noqa: BLE001
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
