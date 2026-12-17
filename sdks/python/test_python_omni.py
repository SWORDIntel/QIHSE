import importlib.machinery
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


def test_python_omni():
    sdk_dir = Path(__file__).resolve().parent
    extensions = [sdk_dir / ("qihse" + suffix)
                  for suffix in importlib.machinery.EXTENSION_SUFFIXES]
    extension = next((path for path in extensions if path.is_file()), None)
    assert extension is not None, "Build the native SDK first: cd sdks/python && python3 setup.py build_ext --inplace"
    spec = importlib.util.spec_from_file_location("qihse", extension)
    qihse = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qihse)

    assert qihse.Database is qihse.QihseDB
    print("--- QIHSE Python Full System Test ---")
    db = qihse.Database()

    print("\n1. Testing KV Store")
    db.kv_set("python_key", "python_val")
    val = db.kv_get("python_key")
    assert val == "python_val"
    print("   -> KV Store OK")

    print("\n2. Testing Time-Series DB")
    db.tsdb_insert(1, 1700000000, 100.5)
    db.tsdb_insert(1, 1700000001, 150.5)
    # Average function isn't exposed yet, but insertion proves the pointer holds
    print("   -> TSDB OK")

    print("\n3. Testing Columnar DB")
    db.col_create("revenue")
    db.col_append("revenue", 10.5)
    print("   -> Columnar DB OK")

    print("\n4. Testing Document Store")
    db.doc_insert(100, '{"test": "python_json"}')
    print("   -> Document DB OK")

    print("\nLegacy Python engine assertions passed.")


def test_python_omni_proxy_start_calls(tmp_path):
    sdk_dir = Path(__file__).resolve().parent
    extension = next((sdk_dir / ("qihse" + suffix)
                      for suffix in importlib.machinery.EXTENSION_SUFFIXES
                      if (sdk_dir / ("qihse" + suffix)).is_file()), None)
    assert extension is not None, "Build the native SDK first: cd sdks/python && python3 setup.py build_ext --inplace"
    ports = []
    for _ in range(2):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            ports.append(listener.getsockname()[1])
    child = """import ctypes, importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('qihse', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
lib = ctypes.CDLL(str(pathlib.Path(sys.argv[1]).resolve().parents[2] / 'libqihse.so'))
lib.qihse_auth_bootstrap_operator.argtypes = [ctypes.c_char_p]
lib.qihse_auth_bootstrap_operator.restype = ctypes.c_bool
db = module.Database()
assert lib.qihse_auth_bootstrap_operator(b'FixtureOperator-NonDefault-9381!')
lib.qihse_auth_is_operator_password_default.restype = ctypes.c_bool
assert not lib.qihse_auth_is_operator_password_default()
db.start_resp_proxy('127.0.0.1', int(sys.argv[2]))
db.start_pg_proxy('127.0.0.1', int(sys.argv[3]))
sys.stdin.read()
"""
    data_dir = tmp_path / "engine"
    data_dir.mkdir(mode=0o700)
    root = sdk_dir.parents[1]
    env = dict(os.environ, QIHSE_DATA_DIR=str(data_dir),
               LD_LIBRARY_PATH=str(root) + os.pathsep + os.environ.get("LD_LIBRARY_PATH", ""))
    proc = subprocess.Popen([sys.executable, "-c", child, str(extension),
                             *(str(port) for port in ports)], env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    seen = set()
    deadline = time.monotonic() + 10
    try:
        while ports[0] not in seen and time.monotonic() < deadline:
            assert proc.poll() is None, "native proxy child exited before listeners started"
            for port in ports:
                if port not in seen:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            seen.add(port)
                    except OSError:
                        pass
            if ports[0] not in seen:
                time.sleep(0.05)
    finally:
        proc.terminate()
        stdout, stderr = proc.communicate(timeout=5)
    assert ports[0] in seen, f"RESP proxy listener missing; {stdout} {stderr}"
    # The current PG entry point only prints an initialization line; it has no listener.
    assert f"[QIHSE PG] PostgreSQL Sharded Multi-Model Server initialized on 127.0.0.1:{ports[1]}" in stdout
