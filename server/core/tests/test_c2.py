"""C2 engine lifecycle test (no network).

Run from the project root:
    python3 -m server.core.tests.test_c2
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

# Assignment: `server` memuat .env (DATA_DIR=data) sebelum modul test berjalan.
os.environ["DATA_DIR"] = tmpdir(prefix="garuda-c2-test-")

from server.core import c2, events  # noqa: E402


def test_lifecycle() -> None:
    events.init_db()
    c2.init_db()

    lst = c2.create_listener(name="test-mtls", proto="mtls", host="127.0.0.1", port=8443)
    assert lst["id"] > 0 and lst["status"] == "running"

    im = c2.generate_implant(
        name="unit-implant", os_name="linux", arch="amd64", mode="session",
        proto="mtls", listener_id=lst["id"], c2_url="http://127.0.0.1:18000",
    )
    assert im["id"] > 0
    assert im["download"].endswith("/download")
    assert "signing_key" not in im

    path = c2.implant_path(im["id"])
    assert path and os.path.isfile(path)
    with open(path, encoding="utf-8") as f:
        body = f.read()
    assert "{{" not in body
    key = c2._implant(im["id"])["plant_key"]
    assert key in body

    reg = c2.register(
        key,
        {"hostname": "test-host", "username": "tester", "os": "linux",
         "arch": "x86_64", "name": "unit-implant"},
        remote_addr="127.0.0.1",
    )
    assert reg and reg["ok"] and reg["sid"]
    sid = reg["sid"]

    assert c2.register("deadbeef", {"hostname": "x"}) is None
    assert c2.poll(sid, "deadbeef") is None

    task = c2.queue_task(sid, "shell", {"command": "id"})
    assert task["status"] == "queued"

    poll = c2.poll(sid, key)
    assert poll and len(poll["tasks"]) == 1
    tid = poll["tasks"][0]["id"]

    out = c2.submit_result(
        sid, key, tid, "uid=0(root)", True,
        [{"kind": "file", "name": "proof.txt", "content_b64": "aGVsbG8="}],
    )
    assert out and len(out["saved"]) == 1

    tasks = c2.list_tasks(sid)
    assert tasks[-1]["status"] == "done" and "uid=0" in tasks[-1]["result"]

    loot = c2.list_loot()
    assert any(x["name"] == "proof.txt" for x in loot)
    assert c2.loot_path(loot[0]["id"]) is not None

    st = c2.state()
    assert st["stats"]["sessions"] >= 1
    assert st["stats"]["implants"] >= 1

    c2.kill_session(sid)
    assert c2.poll(sid, key)["kill"] is True

    c2.delete_session(sid)
    assert c2.poll(sid, key) is None

    print("test_c2: OK")


if __name__ == "__main__":
    test_lifecycle()
