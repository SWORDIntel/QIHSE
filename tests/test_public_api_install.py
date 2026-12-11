"""Exercise installed headers and libraries without checkout include paths."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PublicAPIInstall(unittest.TestCase):
    def run_command(self, args, *, cwd=None, env=None, success=True):
        result = subprocess.run(args, cwd=cwd or ROOT, env=env or self.env,
                                text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=300)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        return result.stdout

    def setUp(self):
        self.env = os.environ.copy()
        for key in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "CPATH",
                    "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH"):
            self.env.pop(key, None)
        self.env["LD_LIBRARY_PATH"] = str(ROOT) + os.pathsep + self.env.get("LD_LIBRARY_PATH", "")
        self.cc = shlex.split(os.environ.get("CC", "cc"))
        self.cxx = shlex.split(os.environ.get("CXX", "c++"))

    def test_source_vector_header_with_minimal_include_path(self):
        with tempfile.TemporaryDirectory(prefix="qihse-source-header-") as directory:
            source = Path(directory) / "consumer.c"
            source.write_text("#include <qihse_vector_db.h>\n")
            self.run_command(self.cc + ["-std=c11", "-D_GNU_SOURCE", "-Werror",
                "-fsyntax-only", f"-I{ROOT / 'include'}", str(source)], cwd=directory)

    def test_staged_core_math_headers(self):
        """Canonical math types compose in an installed C or C++ consumer."""
        with tempfile.TemporaryDirectory(prefix="qihse-core-headers-") as directory:
            work = Path(directory)
            stage = work / "stage"
            self.run_command(["make", "--no-print-directory", "install-headers",
                              f"DESTDIR={stage}", "PREFIX=/sdk"])
            headers = stage / "sdk/include"
            names = ("qihse.h", "qihse_math.h", "qihse_search.h", "qihse_math_types.h")
            for name in names:
                self.assertTrue((headers / "qihse" / name).is_file(), name)
            cases = [(name, (name,)) for name in names]
            cases.extend((("combined", names), ("reverse", tuple(reversed(names)))))
            for compiler, standard, extension in ((self.cc, "c11", "c"),
                                                   (self.cxx, "c++11", "cpp")):
                for label, includes in cases:
                    with self.subTest(language=standard, headers=label):
                        source = work / f"consumer.{extension}"
                        source.write_text("".join(
                            f"#include <qihse/{name}>\n" for name in includes))
                        self.run_command(compiler + [f"-std={standard}", "-D_GNU_SOURCE",
                            "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
                            f"-I{headers}", str(source)], cwd=work)

    def test_staged_install_and_dependency_failure(self):
        with tempfile.TemporaryDirectory(prefix="qihse-public-api-") as directory:
            work = Path(directory)
            stage = work / "stage"
            prefix = "/public-sdk"
            self.run_command(["make", "--no-print-directory", "install",
                              f"DESTDIR={stage}", f"PREFIX={prefix}"])
            sdk = stage / prefix.lstrip("/")
            headers = sdk / "include"
            default_stage = work / "default stage"
            self.run_command(["make", "--no-print-directory", "install-headers",
                              f"DESTDIR={default_stage}", "PREFIX=/usr/local"])
            self.assertTrue((default_stage / "usr/local/include/qihse/qihse.h").is_file())
            self.assertFalse((stage / "usr/local").exists())
            self.assertFalse((sdk / "src").exists())
            self.assertTrue((sdk / "bin/qihse-backup").is_file())
            self.assertTrue((sdk / "bin/qihse-admin-cli").is_file())
            # Do not let omitted API roots silently skip their compile checks.
            required = {"qihse.h", "qihse_math.h", "qihse_search.h", "qihse_math_types.h",
                        "qihse_auth_maintenance.h", "qihse_schema.h", "qihse_table_store.h",
                        "qihse_backup.h", "qihse_shared_backup.h", "qihse_operations.h",
                        "qihse_sql_parser.h", "qihse_sql_extensions.h",
                        "qihse_sql_fts.h", "qihse_sql_row_index.h",
                        "qihse_uwp_sql_txn_schema.h", "qihse_pg_wire.h",
                        "qihse_cluster_slot.h", "qihse_cluster_maintenance.h", "qihse_crc16.h",
                        "qihse_kv_store.h", "qihse_wal_checkpoint_journal.h", "qihse_resp_engine.h",
                        "qihse_resp_wire.h", "qihse_qkp.h", "qihse_ct_group_config.h"}
            installed = {header.name for header in (headers / "qihse").glob("*.h")}
            self.assertTrue(required <= installed, f"Missing headers: {required - installed}")
            # Relative includes from the public roots resolve these at the SDK
            # include root, alongside qihse/, exactly as in the source layout.
            for name in ("memory/include/qihse_uma.h", "memory/include/qihse_memory.h",
                         "orchestration/include/qihse_hetero.h", "core/qihse_abi.h"):
                self.assertTrue((headers / name).is_file(), f"Missing transitive header: {name}")
            # Compile roots separately: legacy qihse.h and SQL enums are distinct APIs.
            for name in sorted(installed):
                source = work / "header.c"
                source.write_text(f"#include <qihse/{name}>\n")
                self.run_command(self.cc + ["-std=c11", "-D_GNU_SOURCE", "-Werror",
                                 "-fsyntax-only", f"-I{headers}", str(source)], cwd=work)
            # The legacy compute API and orchestration API intentionally use
            # distinct device typedefs; their headers must compose in either order.
            for order, includes in (
                ("compute-first", ('#include <qihse/qihse_hetero.h>\n'
                                    '#include <orchestration/include/qihse_hetero.h>\n')),
                ("orchestration-first", ('#include <orchestration/include/qihse_hetero.h>\n'
                                          '#include <qihse/qihse_hetero.h>\n')),
            ):
                source = work / f"hetero-{order}.c"
                source.write_text(includes +
                    'int main(void) {\n'
                    '  qihse_compute_device_type_t compute = QIHSE_DEV_CPU_AMX;\n'
                    '  qihse_device_type_t orchestration = QIHSE_DEVICE_CPU_AMX;\n'
                    '  return (int)compute + (int)orchestration;\n'
                    '}\n')
                self.run_command(self.cc + ["-std=c11", "-D_GNU_SOURCE", "-Werror",
                    "-fsyntax-only", f"-I{headers}", str(source)], cwd=work)
            source = work / "consumer.c"
            shutil.copyfile(ROOT / "tests/public_api_install_smoke.c", source)
            consumer = work / "consumer"
            library = sdk / "lib"
            self.run_command(self.cc + ["-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra",
                             "-Werror", f"-I{headers}", str(source), f"-L{library}",
                             f"-Wl,-rpath-link,{ROOT}", "-lqihse", "-o", str(consumer)], cwd=work)
            runtime = self.env.copy()
            runtime["LD_LIBRARY_PATH"] = str(library) + os.pathsep + runtime["LD_LIBRARY_PATH"]
            self.assertIn("consumer: OK", self.run_command([str(consumer)], cwd=work, env=runtime))
            dependencies = self.run_command(["ldd", str(consumer)], cwd=work, env=runtime)
            self.assertNotIn("not found", dependencies)
            self.assertIn(str(library / "libqihse.so"), dependencies)
            # New recovery APIs must ship their headers and resolve from the staged library.
            recovery_source = work / "shared_backup_consumer.c"
            recovery_source.write_text(
                '#include <qihse/qihse_shared_backup.h>\n'
                'int main(void) {\n'
                '    bool (*volatile verify)(const char *, qihse_user_t *,\n'
                '        const uint8_t *, size_t, qihse_shared_backup_info_t *) =\n'
                '        qihse_shared_backup_verify_user;\n'
                '    qihse_shared_backup_result_t (*volatile unpack)(const char *, const char *,\n'
                '        qihse_user_t *, const uint8_t *, size_t, qihse_shared_backup_info_t *) =\n'
                '        qihse_shared_backup_unpack_user;\n'
                '    qihse_shared_backup_result_t (*volatile export_package)(const char *,\n'
                '        const qihse_shared_backup_sources_t *, qihse_user_t *, const uint8_t *,\n'
                '        size_t, qihse_shared_backup_info_t *) = qihse_shared_backup_export_user;\n'
                '    return verify && unpack && export_package ? 0 : 1;\n'
                '}\n')
            for compiler, standard in ((self.cc, "c11"), (self.cxx, "c++11")):
                recovery_consumer = work / f"shared_backup_consumer-{standard}"
                self.run_command(compiler + [f"-std={standard}", "-D_GNU_SOURCE", "-Wall", "-Wextra",
                    "-Werror", f"-I{headers}", str(recovery_source), f"-L{library}",
                    f"-Wl,-rpath-link,{ROOT}", "-lqihse", "-o", str(recovery_consumer)], cwd=work)
                self.run_command([str(recovery_consumer)], cwd=work, env=runtime)
            # Resolve the public multi-peer APIs from the staged SDK, not checkout headers.
            replication_source = work / "replication_consumer.c"
            replication_source.write_text(
                '#include <qihse/qihse_resp_engine.h>\n'
                '#include <qihse/qihse_qkp.h>\n'
                'int main(void) {\n'
                '    bool (*volatile add_peer)(qihse_resp_server_t *, const char *,\n'
                '        const char *, const qihse_user_t *) =\n'
                '        qihse_resp_server_add_replication_peer;\n'
                '    qihse_qkp_result_t (*volatile negotiate)(int,\n'
                '        const qihse_qkp_config_t *, const qihse_qkp_replication_peer_t *,\n'
                '        size_t, qihse_qkp_session_t **) =\n'
                '        qihse_qkp_server_negotiate_with_replication_peers;\n'
                '    bool (*volatile is_peer)(const qihse_qkp_session_t *,\n'
                '        const qihse_qkp_replication_peer_t *, size_t) =\n'
                '        qihse_qkp_session_is_replication_peer_any;\n'
                '    qihse_qkp_replication_peer_t peers[QIHSE_QKP_MAX_REPLICATION_PEERS] = {0};\n'
                '    return add_peer && negotiate && is_peer &&\n'
                '        sizeof(peers) / sizeof(peers[0]) == 16 ? 0 : 1;\n'
                '}\n')
            replication_consumer = work / "replication_consumer"
            self.run_command(self.cc + ["-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra",
                             "-Werror", f"-I{headers}", str(replication_source), f"-L{library}",
                             f"-Wl,-rpath-link,{ROOT}", "-lqihse", "-o", str(replication_consumer)],
                             cwd=work)
            self.run_command([str(replication_consumer)], cwd=work, env=runtime)
            replication_dependencies = self.run_command(
                ["ldd", str(replication_consumer)], cwd=work, env=runtime)
            self.assertNotIn("not found", replication_dependencies)
            self.assertIn(str(library / "libqihse.so"), replication_dependencies)
            # Keep the KV C++ root separate from legacy/SQL namespace conflicts.
            cpp_source = work / "kv_consumer.cpp"
            cpp_source.write_text(
                '#include <qihse/qihse_kv_store.h>\n'
                '#include <qihse/qihse_auth_maintenance.h>\n'
                'int main() {\n'
                '    qihse_auth_maintenance_status_t (*volatile capabilities)(\n'
                '        const qihse_user_t *, qihse_auth_maintenance_caps_t *) =\n'
                '        qihse_auth_maintenance_capabilities;\n'
                '    if (!capabilities) return 2;\n'
                '    qihse_kv_store_t *(*volatile create_user)(qihse_user_t *) =\n'
                '        qihse_kv_store_create_user;\n'
                '    return create_user ? 0 : 1;\n'
                '}\n')
            cpp_consumer = work / "kv_consumer"
            self.run_command(self.cxx + ["-std=c++11", "-D_GNU_SOURCE", "-Wall", "-Wextra",
                             "-Werror", f"-I{headers}", str(cpp_source), f"-L{library}",
                             f"-Wl,-rpath-link,{ROOT}", "-lqihse", "-o", str(cpp_consumer)],
                             cwd=work)
            self.run_command([str(cpp_consumer)], cwd=work, env=runtime)
            cpp_dependencies = self.run_command(["ldd", str(cpp_consumer)], cwd=work, env=runtime)
            self.assertNotIn("not found", cpp_dependencies)
            self.assertIn(str(library / "libqihse.so"), cpp_dependencies)
            self.run_command(["bash", str(ROOT / "scripts/install_qihse.sh"),
                              "--check-dependencies"], cwd=work, env=runtime)
            # Shadow the SONAME: the real loader must reject the broken dependency.
            missing = work / "missing"
            missing.mkdir()
            (missing / "libstemmer.so.0d").write_text("not an ELF shared library\n")
            broken = runtime.copy()
            broken["LD_LIBRARY_PATH"] = str(missing) + os.pathsep + runtime["LD_LIBRARY_PATH"]
            for command in (["make", "--no-print-directory", "check-runtime-deps"],
                            ["bash", str(ROOT / "scripts/install_qihse.sh"), "--check-dependencies"]):
                output = self.run_command(command, env=broken, success=False)
                self.assertIn("libstemmer.so.0d unavailable", output)
                self.assertIn("Install libstemmer0d", output)
            self.run_command([str(consumer), "missing-stemmer"], cwd=work, env=broken)
            # A loadable but incompatible library must fail the symbol check too.
            shim = work / "shim.c"
            shim.write_text("int not_a_stemmer(void) { return 0; }\n")
            self.run_command(self.cc + ["-shared", "-fPIC", str(shim), "-o",
                                      str(missing / "libstemmer.so.0d")], cwd=work)
            output = self.run_command(["make", "--no-print-directory", "check-runtime-deps"],
                                      env=broken, success=False)
            self.assertIn("sb_stemmer_new", output)
            self.run_command([str(consumer), "missing-stemmer"], cwd=work, env=broken)


if __name__ == "__main__":
    unittest.main(verbosity=2)
