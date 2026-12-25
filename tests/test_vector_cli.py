"""Disposable cross-process vector CLI create/insert/index/search regression."""
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "qihse"


class VectorCliWorkflow(unittest.TestCase):
    def test_cli_imports_matched_checkout_wrapper(self):
        with tempfile.TemporaryDirectory(prefix="qihse-cli-import-") as directory:
            decoy = Path(directory) / "qihse"
            decoy.mkdir()
            (decoy / "__init__.py").write_text("raise RuntimeError('foreign qihse package loaded')\n")
            result = subprocess.run(
                [sys.executable, "-c", "import runpy; print(runpy.run_path('scripts/qihse-db')['qihse'].__file__)"],
                cwd=ROOT, env={**os.environ, "PYTHONPATH": directory,
                               "QIHSE_LIB_PATH": str(ROOT / "libqihse.so")},
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(result.stdout.strip()).resolve(),
                             ROOT / "python" / "qihse" / "__init__.py")

    def test_empty_create_reopens_for_import_and_search(self):
        with tempfile.TemporaryDirectory(prefix="qihse-vector-cli-") as directory:
            work = Path(directory)
            state = work / "state"
            state.mkdir(mode=0o700)
            keys = work / "keys"
            keys.mkdir(mode=0o700)
            keygen = subprocess.run([str(ROOT / "qihse_keygen"), str(keys)],
                                    cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(keygen.returncode, 0, keygen.stderr)
            self.assertTrue((keys / "qihse_kem_key.pem").is_file())
            db = work / "vectors.qdb"
            vectors = np.random.default_rng(7100).normal(size=(64, 8)).astype(np.float32)
            vectors /= np.linalg.norm(vectors, axis=1, keepdims=True)
            vectors[0] = [1, 0, 0, 0, 0, 0, 0, 0]
            ids = np.arange(1000, 1064, dtype=np.uint64)
            vector_path, id_path, query_path = (work / name for name in
                                                ("vectors.npy", "ids.npy", "query.npy"))
            np.save(vector_path, vectors)
            np.save(id_path, ids)
            np.save(query_path, vectors[0])
            env = {**os.environ, "QIHSE_DATA_DIR": str(state),
                   "QIHSE_KEY_DIR": str(keys),
                   "QIHSE_OPERATOR_PASSWORD": "VectorCliTestPassword1!",
                   "QIHSE_LIB_PATH": str(ROOT / "libqihse.so")}
            env.pop("QIHSE_ALLOW_INSECURE_CONTAINER", None)
            env.pop("QIHSE_SKIP_INTEGRITY", None)

            def run(*args):
                return subprocess.run([str(LAUNCHER), "db", *map(str, args)],
                                      cwd=ROOT, env=env, text=True, capture_output=True)

            created = run("create", "--path", db, "--dims", 8)
            self.assertEqual(created.returncode, 0, created.stderr)
            self.assertTrue(db.is_file())
            empty_digest = hashlib.sha256(db.read_bytes()).digest()
            duplicate = run("create", "--path", db, "--dims", 8)
            self.assertNotEqual(duplicate.returncode, 0, "create must not overwrite existing data")
            self.assertEqual(hashlib.sha256(db.read_bytes()).digest(), empty_digest)

            inserted = run("insert", "--db", db, "--vectors", vector_path, "--ids", id_path)
            self.assertEqual(inserted.returncode, 0, inserted.stderr)
            self.assertIn("Inserted 64 vectors", inserted.stdout)
            indexed = run("build-graph", "--db", db)
            self.assertEqual(indexed.returncode, 0, indexed.stderr)
            result = run("search", "--db", db, "--query", query_path, "--k", 5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("id=1000  score=1.000000", result.stdout)


if __name__ == "__main__":
    unittest.main()
