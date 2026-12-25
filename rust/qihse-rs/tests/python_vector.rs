//! Native FFI-focused tests for the partial Python vector API port.
//! `lib.rs` export belongs to a separate owner; include this source by path
//! until it is registered as a normal crate module.
#[path = "../src/python_vector.rs"]
mod python_vector;

use python_vector::{
    AnchorIndex, FTSIndex, KeystoneClass, NativeVectorDB, NeuralClassifier, Principal, VectorQuery,
};
pub use qihse_rs::ffi;
use std::ffi::{c_void, CString};

// Matched to persistence/qihse_vector_store.h (not exported through wrapper.h).
#[repr(C)]
struct SnapshotRow {
    id: u64,
    vector_offset: u64,
    metadata_offset: u64,
    metadata_size: u64,
    generation: u64,
    flags: u32,
    classification: u16,
    sci: u16,
}

#[repr(C)]
struct SnapshotFlush {
    dims: u32,
    generation: u64,
    rows: *const SnapshotRow,
    row_count: usize,
    vectors: *const c_void,
    vector_bytes: usize,
    metadata: *const c_void,
    metadata_bytes: usize,
    idmap: *const c_void,
    idmap_count: usize,
    trinary: *const c_void,
    trinary_bytes: usize,
    trinary_generation: u64,
    trinary_row_bytes: u64,
    trinary_flags: u32,
    magnitude: *const c_void,
    magnitude_bytes: usize,
    magnitude_generation: u64,
    magnitude_row_bytes: u64,
    magnitude_flags: u32,
    edges: *const c_void,
    edges_bytes: usize,
}

unsafe extern "C" {
    fn qihse_vector_store_flush_user(
        path: *const i8,
        user: *mut ffi::qihse_user_t,
        snapshot: *const SnapshotFlush,
    ) -> bool;
    fn qihse_vector_db_open_user(
        backend: ffi::qihse_vector_db_backend_e,
        uma: ffi::qihse_uma_manager_t,
        path: *const i8,
        flags: u32,
        user: *mut ffi::qihse_user_t,
    ) -> ffi::qihse_vector_db_t;
    fn qihse_vector_db_update_by_id_user(
        db: ffi::qihse_vector_db_t,
        user: *mut ffi::qihse_user_t,
        id: u64,
        vector: *const f32,
        dims: usize,
        metadata: *const c_void,
        metadata_size: usize,
    ) -> bool;
}

#[test]
fn native_classifier_and_anchor_match_public_contract() {
    assert!(NeuralClassifier::classify("").is_err());
    let (class, name, confidence) =
        NeuralClassifier::classify("government infrastructure policy").unwrap();
    assert!(!name.is_empty());
    assert!((0.0..=1.0).contains(&confidence));
    assert!((class as i32) <= KeystoneClass::Consumer as i32);
    let sorted = [-5, 1, 1, 9];
    assert_eq!(AnchorIndex::lower_bound(&sorted, 1), 1);
    assert_eq!(AnchorIndex::lower_bound(&sorted, 2), 3);
    assert_eq!(AnchorIndex::search(&sorted, 9), Some(3));
    assert_eq!(AnchorIndex::search(&sorted, 2), None);
    assert_eq!(AnchorIndex::lower_bound(&[], 2), 0);
}

#[test]
fn native_vector_and_fts_are_principal_scoped() {
    // Separate audit/chain writer from other test binaries; no production path.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::current_dir()
        .unwrap()
        .join(format!("qihse-rs-vector-{}-{nonce}", std::process::id()));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    std::env::set_var("QIHSE_DATA_DIR", &dir);
    std::env::set_var("QIHSE_FIPS_MODE", "disabled");
    std::env::set_var("QIHSE_ALLOW_INSECURE_CONTAINER", "1");
    assert!(unsafe { ffi::qihse_auth_init() });
    let operator_password = "SecureOpPass1!";
    assert!(unsafe {
        ffi::qihse_auth_bootstrap_operator(CString::new(operator_password).unwrap().as_ptr())
    });
    // SAFETY: This test owns native auth in its process; no reset, shutdown,
    // deletion, or concurrent auth mutation occurs while these principals are
    // used. Both principals and their index uses end before audit shutdown.
    let operator = unsafe { Principal::authenticate_id(0, operator_password) }.unwrap();
    let operator_handle = unsafe { ffi::qihse_auth_get_user(0) };
    let guest_password = CString::new("GuestPass123!").unwrap();
    assert!(!unsafe {
        ffi::qihse_auth_create_user(
            operator_handle,
            7001,
            2,
            0,
            0,
            guest_password.as_ptr(),
            false,
        )
    }
    .is_null());
    let guest = unsafe { Principal::authenticate_id(7001, "GuestPass123!") }.unwrap();
    assert!(unsafe { Principal::authenticate_id(7001, "wrong password") }.is_err());

    let sci_password = CString::new("SciPass12345!").unwrap();
    assert!(!unsafe {
        ffi::qihse_auth_create_user(
            operator_handle,
            7002,
            ffi::QIHSE_ROLE_GUEST as u16,
            0,
            1,
            sci_password.as_ptr(),
            false,
        )
    }
    .is_null());
    let sci_user = unsafe { Principal::authenticate_id(7002, "SciPass12345!") }.unwrap();
    let tenant_password = CString::new("TenantPass123!").unwrap();
    assert!(!unsafe {
        ffi::qihse_auth_create_tenant_user(
            operator_handle,
            7,
            7003,
            ffi::QIHSE_ROLE_GUEST as u16,
            5,
            1,
            tenant_password.as_ptr(),
            false,
        )
    }
    .is_null());
    let tenant = unsafe { Principal::authenticate_id(7003, "TenantPass123!") }.unwrap();

    let mut public = FTSIndex::new().unwrap();
    let mut mixed = FTSIndex::new().unwrap();
    unsafe {
        public.add_document(
            &operator,
            20,
            "alpha bravo public",
            0,
            0,
            KeystoneClass::Unknown,
        )
    }
    .unwrap();
    unsafe {
        mixed.add_document(
            &operator,
            20,
            "alpha bravo public",
            0,
            0,
            KeystoneClass::Unknown,
        )
    }
    .unwrap();
    assert!(unsafe {
        mixed.add_document(
            &guest,
            21,
            "alpha alpha protected",
            5,
            0,
            KeystoneClass::Government,
        )
    }
    .is_err());
    unsafe {
        mixed.add_document(
            &operator,
            21,
            "alpha alpha protected",
            5,
            0,
            KeystoneClass::Government,
        )
    }
    .unwrap();
    unsafe {
        mixed.add_document(
            &operator,
            24,
            "sierra tango compartment",
            0,
            1,
            KeystoneClass::Corporate,
        )
    }
    .unwrap();
    let baseline = unsafe { public.search(&guest, "alpha", 4, 0) }.unwrap();
    let visible = unsafe { mixed.search(&guest, "alpha", 4, 0) }.unwrap();
    assert_eq!(
        baseline, visible,
        "hidden rows must not affect BM25 corpus statistics"
    );
    assert_eq!(
        unsafe { mixed.get_semantic_class(&guest, 21) }.unwrap(),
        KeystoneClass::Unknown,
        "direct-ID lookup must hide high-classification rows"
    );
    assert!(
        unsafe { mixed.search(&guest, "protected", 4, 0) }
            .unwrap()
            .iter()
            .all(|row| row.doc_id != 21),
        "iteration must not return high-classification rows"
    );
    assert_eq!(
        unsafe { mixed.get_semantic_class(&operator, 21) }.unwrap(),
        KeystoneClass::Government
    );
    assert_eq!(
        unsafe { mixed.get_semantic_class(&guest, 24) }.unwrap(),
        KeystoneClass::Unknown,
        "direct-ID lookup must hide rows outside the caller's SCI compartments"
    );
    assert!(
        unsafe { mixed.search(&guest, "sierra", 4, 0) }
            .unwrap()
            .iter()
            .all(|row| row.doc_id != 24),
        "iteration must not return rows outside SCI compartments"
    );
    assert_eq!(
        unsafe { mixed.get_semantic_class(&sci_user, 24) }.unwrap(),
        KeystoneClass::Corporate
    );
    assert!(
        unsafe { mixed.search(&sci_user, "sierra", 4, 0) }
            .unwrap()
            .iter()
            .any(|row| row.doc_id == 24),
        "authorized SCI principal should retrieve the row"
    );
    assert!(unsafe { mixed.search(&tenant, "alpha", 4, 0) }.is_err());
    assert!(unsafe { mixed.get_semantic_class(&tenant, 20) }.is_err());
    assert!(unsafe {
        mixed.add_document(
            &tenant,
            25,
            "tenant index write",
            0,
            0,
            KeystoneClass::Consumer,
        )
    }
    .is_err());
    assert_eq!(
        unsafe {
            mixed.search(
                &operator,
                "alpha",
                4,
                1 << (KeystoneClass::Government as u8),
            )
        }
        .unwrap()
        .len(),
        1
    );
    assert!(unsafe { mixed.search(&guest, "al\0pha", 4, 0) }.is_err());

    let export = dir.join("classified.qfts");
    let export_path = export.to_str().unwrap();
    assert!(unsafe { mixed.save(&guest, export_path) }.is_err());
    assert!(!export.exists());
    unsafe { mixed.save(&operator, export_path) }.unwrap();
    assert!(unsafe { FTSIndex::load(&guest, export_path) }.is_err());
    assert!(unsafe { mixed.save(&tenant, export_path) }.is_err());
    assert!(unsafe { FTSIndex::load(&tenant, export_path) }.is_err());
    let loaded = unsafe { FTSIndex::load(&operator, export_path) }.unwrap();
    assert_eq!(
        unsafe { loaded.search(&operator, "protected", 2, 0) }.unwrap()[0].doc_id,
        21
    );

    let mut vectors = NativeVectorDB::create(None).unwrap();
    assert!(vectors.add_vectors(&[1.0, 0.0], 3, Some(&[22])).is_err());
    vectors
        .add_vectors(&[1.0, 0.0, 0.0, 1.0], 2, Some(&[22, 23]))
        .unwrap();
    let nearest = unsafe {
        vectors.search(
            &guest,
            VectorQuery {
                vector: &[1.0, 0.0],
                top_k: 2,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .unwrap();
    assert_eq!(nearest.first().unwrap().id, 22);
    assert!(
        unsafe {
            vectors.search(
                &tenant,
                VectorQuery {
                    vector: &[1.0, 0.0],
                    top_k: 2,
                    mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                    metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
                },
            )
        }
        .is_err(),
        "tenant vector access must fail closed without native tenant labels"
    );
    assert!(
        unsafe {
            vectors.search(
                &guest,
                VectorQuery {
                    vector: &[1.0, 0.0],
                    top_k: 2,
                    mode:
                        ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_TRINARY_MAGNITUDE_BYPASS,
                    metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
                },
            )
        }
        .is_err(),
        "missing opt-in sidecar must fail, not fall back to exact"
    );
    vectors.close().unwrap();
    assert!(unsafe {
        vectors.search(
            &guest,
            VectorQuery {
                vector: &[1.0, 0.0],
                top_k: 2,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .is_err());
    drop(vectors);

    let empty_path = dir.join("created.qdb");
    let empty_name = empty_path.to_str().unwrap();
    assert!(NativeVectorDB::create(Some(empty_name)).is_err());
    assert!(unsafe { NativeVectorDB::create_file(&tenant, empty_name) }.is_err());
    let mut empty = unsafe { NativeVectorDB::create_file(&operator, empty_name) }.unwrap();
    assert!(empty.add_vectors(&[1.0, 0.0], 2, Some(&[100])).is_err());
    assert!(empty.close().is_err());
    assert!(unsafe { empty.flush(&guest) }.is_err());
    assert!(unsafe { empty.close_user(&guest) }.is_err());
    // Destroying without close must not silently publish an unauthenticated snapshot.
    drop(empty);

    let snapshot_path = dir.join("labelled.qdb");
    let snapshot_name = snapshot_path.to_str().unwrap();
    // Real native-labelled snapshot: authorization occurs before any row or
    // payload is materialized through the Rust open_file boundary.
    let ids = [711u64, 712, 813, 900];
    let payload = [1.0f32, 0.0, 0.0, 1.0, -1.0, 0.0, 0.0, -1.0];
    let labels = b"HIGH-VECTOR-MARKER\0SCI-MARKER\0FOREIGN-MARKER\0PUBLIC-MARKER\0";
    let offsets = [0u64, 19, 30, 45];
    let sizes = [19u64, 11, 15, 14];
    let rows: Vec<_> = (0..4)
        .map(|i| SnapshotRow {
            id: ids[i],
            vector_offset: (i * 2 * std::mem::size_of::<f32>()) as u64,
            metadata_offset: offsets[i],
            metadata_size: sizes[i],
            generation: 1,
            flags: 1 | 4,
            classification: [3, 2, 0, 0][i],
            sci: [1, 1, 0, 0][i],
        })
        .collect();
    let seed = SnapshotFlush {
        dims: 2,
        generation: 1,
        rows: rows.as_ptr(),
        row_count: rows.len(),
        vectors: payload.as_ptr().cast(),
        vector_bytes: std::mem::size_of_val(&payload),
        metadata: labels.as_ptr().cast(),
        metadata_bytes: labels.len(),
        idmap: std::ptr::null(),
        idmap_count: 0,
        trinary: std::ptr::null(),
        trinary_bytes: 0,
        trinary_generation: 0,
        trinary_row_bytes: 0,
        trinary_flags: 0,
        magnitude: std::ptr::null(),
        magnitude_bytes: 0,
        magnitude_generation: 0,
        magnitude_row_bytes: 0,
        magnitude_flags: 0,
        edges: std::ptr::null(),
        edges_bytes: 0,
    };
    let path = CString::new(snapshot_name).unwrap();
    assert!(unsafe { qihse_vector_store_flush_user(path.as_ptr(), operator_handle, &seed) });
    for denied in [&guest, &sci_user, &tenant] {
        assert!(
            unsafe { NativeVectorDB::open_file(denied, snapshot_name) }.is_err(),
            "low-clearance, wrong-SCI, and foreign-tenant snapshot opens must fail"
        );
    }
    let mut reopened = unsafe { NativeVectorDB::open_file(&operator, snapshot_name) }.unwrap();
    let hits = unsafe {
        reopened.search(
            &operator,
            VectorQuery {
                vector: &[1.0, 0.0],
                top_k: 4,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .unwrap();
    assert!(hits.iter().any(|hit| hit.id == 711));
    assert!(unsafe {
        reopened.search(
            &tenant,
            VectorQuery {
                vector: &[1.0, 0.0],
                top_k: 4,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .is_err());
    assert!(unsafe { reopened.flush(&guest) }.is_err());
    assert!(unsafe { reopened.close_user(&guest) }.is_err());
    unsafe { reopened.flush(&operator) }.unwrap();
    unsafe { reopened.close_user(&operator) }.unwrap();

    // A committed labelled v2 WAL replays for the bound principal, but a
    // low-clearance principal cannot materialize its protected payload.
    let pending = unsafe {
        qihse_vector_db_open_user(
            ffi::qihse_vector_db_backend_e_QIHSE_VECTOR_DB_INMEMORY,
            std::ptr::null_mut(),
            path.as_ptr(),
            1u32 << 3,
            operator_handle,
        )
    };
    assert!(!pending.is_null());
    let replacement = [7.0f32, 8.0];
    assert!(unsafe {
        qihse_vector_db_update_by_id_user(
            pending,
            operator_handle,
            711,
            replacement.as_ptr(),
            2,
            std::ptr::null(),
            0,
        )
    });
    unsafe { ffi::qihse_vector_db_destroy(pending) };
    assert!(unsafe { NativeVectorDB::open_file(&guest, snapshot_name) }.is_err());
    let mut recovered = unsafe { NativeVectorDB::open_file(&operator, snapshot_name) }.unwrap();
    let replayed = unsafe {
        recovered.search(
            &operator,
            VectorQuery {
                vector: &replacement,
                top_k: 4,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .unwrap();
    assert!(replayed.iter().any(|hit| hit.id == 711));
    unsafe { recovered.close_user(&operator) }.unwrap();

    // Writable file-backed parity: labelled insert/update/delete through the
    // authenticated boundary, crash-reopen WAL replay, and fail-closed
    // principal mismatch — all without a flush on the destroyed handle.
    let writable_path = dir.join("writable.qdb");
    let writable_name = writable_path.to_str().unwrap();
    let mut writable = unsafe { NativeVectorDB::create_file(&operator, writable_name) }.unwrap();
    let write_ids = [711u64, 712];
    let write_vec = [4.0f32, 5.0, 6.0, 7.0];
    unsafe { writable.insert(&operator, Some(&write_ids), &write_vec, 2, 3, 1) }.unwrap();
    assert!(
        unsafe { writable.insert(&guest, Some(&[999]), &[1.0, 1.0], 2, 0, 0) }.is_err(),
        "mismatched principal must fail closed before native"
    );
    unsafe { writable.update_by_id(&operator, 711, &[9.0, 9.0]) }.unwrap();
    assert!(unsafe { writable.update_by_id(&guest, 711, &[1.0, 1.0]) }.is_err());
    unsafe { writable.delete_by_id(&operator, 712) }.unwrap();
    assert!(unsafe { writable.delete_by_id(&guest, 711) }.is_err());
    drop(writable); /* Non-flushing drop: rows survive only in labelled WAL. */
    assert!(unsafe { NativeVectorDB::open_file(&guest, writable_name) }.is_err());
    let mut w_recovered = unsafe { NativeVectorDB::open_file(&operator, writable_name) }.unwrap();
    let hits = unsafe {
        w_recovered.search(
            &operator,
            VectorQuery {
                vector: &[9.0, 9.0],
                top_k: 4,
                mode: ffi::qihse_vector_db_query_mode_e_QIHSE_VDB_QUERY_FLOAT32,
                metric: ffi::qihse_distance_metric_e_QIHSE_DISTANCE_COSINE,
            },
        )
    }
    .unwrap();
    assert!(hits.iter().any(|hit| hit.id == 711));
    assert!(hits.iter().all(|hit| hit.id != 712));
    unsafe { w_recovered.flush(&operator) }.unwrap();
    unsafe { w_recovered.close_user(&operator) }.unwrap();

    drop(loaded);
    drop(mixed);
    drop(public);
    unsafe extern "C" {
        fn qihse_audit_shutdown();
    }
    unsafe {
        qihse_audit_shutdown();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
