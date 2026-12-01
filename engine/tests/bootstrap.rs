use prdb_engine::bootstrap::{
    BootstrapError, StorageInstance, initialize, receive_bootstrap_handoff, resume,
};
use prdb_engine::catalog::decode_registered_envelope;
use prdb_engine::credentials::hash_token_secret;
use prdb_engine::index_locator::IndexLocator;
use prdb_engine::ipc::{IpcFrame, read_frame, write_frame};
use prdb_engine::metadata::EngineMetadata;
use prdb_engine::schema::{CATALOG, ENGINE_META, ENGINE_TABLE_NAMES, INDEXES};
use prdb_engine::startup::{StartupError, validate_persisted_records};
use prdb_engine::storage_manager::{StorageManager, StorageManagerConfig, StorageManagerInitError};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("prdb-bootstrap-{}-{id}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        Self(root.join("data"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let root = self.0.parent().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

fn expiry() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    now + 86_400_000_000
}

fn verifier_revoked(database: &Database, token_id: [u8; 16]) -> bool {
    let key = [16u16.to_be_bytes().as_slice(), &[1], &token_id].concat();
    let read = database.begin_read().unwrap();
    let catalog = read.open_table(CATALOG).unwrap();
    let value = catalog.get(key.as_slice()).unwrap().unwrap();
    let record = decode_registered_envelope(value.value()).unwrap();
    record
        .fields
        .iter()
        .find(|field| field.tag == 7)
        .is_some_and(|field| field.payload == [1])
}

fn verifier_hash(database: &Database, token_id: [u8; 16]) -> Vec<u8> {
    let key = [16u16.to_be_bytes().as_slice(), &[1], &token_id].concat();
    let read = database.begin_read().unwrap();
    let catalog = read.open_table(CATALOG).unwrap();
    let value = catalog.get(key.as_slice()).unwrap().unwrap();
    decode_registered_envelope(value.value())
        .unwrap()
        .fields
        .into_iter()
        .find(|field| field.tag == 4)
        .unwrap()
        .payload
}

#[test]
fn bootstrap_handoff_stays_initializing_and_resume_rotates_secret() {
    let fixture = Fixture::new();
    let mut first = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    assert_eq!(
        std::fs::metadata(&fixture.0).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for filename in [".prdb.lock", ".prdb-bootstrap", "storage.redb"] {
        assert_eq!(
            std::fs::metadata(fixture.0.join(filename))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }
    let admin_id = first.admin_user_id();
    let first_token = first.token_id();
    let first_secret = first.take_secret().unwrap();
    assert_eq!(first_secret.len(), 32);
    assert_eq!(
        verifier_hash(first.database(), first_token),
        hash_token_secret(&first_secret)
    );
    {
        let read = first.database().begin_read().unwrap();
        for table_name in ENGINE_TABLE_NAMES {
            let table = read
                .open_table(TableDefinition::<&[u8], &[u8]>::new(table_name))
                .unwrap();
            for entry in table.iter().unwrap() {
                let (key, value) = entry.unwrap();
                assert!(
                    !key.value()
                        .windows(first_secret.len())
                        .any(|w| w == first_secret)
                );
                assert!(
                    !value
                        .value()
                        .windows(first_secret.len())
                        .any(|w| w == first_secret)
                );
            }
        }
    }
    assert!(first.take_secret().is_none());
    assert_eq!(
        validate_persisted_records(first.database()),
        Err(StartupError::NotReady)
    );
    assert!(matches!(
        StorageManager::new(first.database(), Duration::from_secs(1)),
        Err(StorageManagerInitError::Startup(StartupError::NotReady))
    ));
    assert!(initialize(&fixture.0, "first_admin", expiry()).is_err());
    assert!(matches!(
        StorageInstance::open(&fixture.0),
        Err(BootstrapError::InstanceLocked)
    ));
    assert!(resume(&fixture.0, "first_admin", expiry()).is_err());
    let mut first_secret = first_secret;
    first_secret.zeroize();
    drop(first);

    let mut resumed = resume(&fixture.0, "first_admin", expiry()).unwrap();
    assert_eq!(resumed.admin_user_id(), admin_id);
    assert_ne!(resumed.token_id(), first_token);
    assert!(verifier_revoked(resumed.database(), first_token));
    let mut replacement_secret = resumed.take_secret().unwrap();
    replacement_secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
    assert!(matches!(
        StorageInstance::open(&fixture.0),
        Err(BootstrapError::InstanceLocked)
    ));
    drop(ready);

    let reopened = StorageInstance::open(&fixture.0).unwrap();
    assert!(validate_persisted_records(reopened.database()).is_ok());
    let manager = reopened
        .storage_manager(StorageManagerConfig::default())
        .unwrap();
    assert!(!manager.requires_reopen_after_commit_error());
    drop(manager);
    let reopened = reopened.reopen().unwrap();
    assert!(validate_persisted_records(reopened.database()).is_ok());
    assert!(matches!(
        StorageInstance::open(&fixture.0),
        Err(BootstrapError::InstanceLocked)
    ));
    let manager = reopened
        .storage_manager(StorageManagerConfig::default())
        .unwrap();
    assert!(!manager.requires_reopen_after_commit_error());
    drop(manager);
    drop(reopened);
    assert!(matches!(
        resume(&fixture.0, "first_admin", expiry()),
        Err(BootstrapError::NotInitializing)
    ));
}

#[test]
fn bootstrap_child_exits_after_initialization_commit() {
    let Some(marker_path) = std::env::var_os("PRDB_TEST_BOOTSTRAP_CRASH_MARKER") else {
        return;
    };
    let directory = std::env::var_os("PRDB_TEST_BOOTSTRAP_CRASH_DIRECTORY")
        .expect("child process receives the bootstrap directory");
    let session = initialize(directory, "crash_admin", expiry()).unwrap();
    let mut marker = std::fs::File::create(marker_path).unwrap();
    marker.write_all(&session.token_id()).unwrap();
    marker.sync_all().unwrap();
    unsafe { libc::_exit(77) }
}

#[test]
fn abrupt_process_exit_after_bootstrap_commit_recovers_before_ready() {
    let fixture = Fixture::new();
    let marker_path = fixture.0.with_extension("token-id");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bootstrap_child_exits_after_initialization_commit",
        ])
        .env("PRDB_TEST_BOOTSTRAP_CRASH_MARKER", &marker_path)
        .env("PRDB_TEST_BOOTSTRAP_CRASH_DIRECTORY", &fixture.0)
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(77));

    let token_id: [u8; 16] = std::fs::read(&marker_path)
        .unwrap()
        .try_into()
        .expect("child recorded exactly one token ID");
    let mut resumed = resume(&fixture.0, "crash_admin", expiry()).unwrap();
    assert!(verifier_revoked(resumed.database(), token_id));
    let mut secret = resumed.take_secret().unwrap();
    secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
    drop(ready);
    let reopened = StorageInstance::open(&fixture.0).unwrap();
    assert!(validate_persisted_records(reopened.database()).is_ok());
}

#[test]
fn bootstrap_child_exits_after_resume_token_rotation() {
    let Some(marker_path) = std::env::var_os("PRDB_TEST_BOOTSTRAP_ROTATION_MARKER") else {
        return;
    };
    let directory = std::env::var_os("PRDB_TEST_BOOTSTRAP_ROTATION_DIRECTORY")
        .expect("child process receives the bootstrap directory");
    let session = resume(directory, "rotation_admin", expiry()).unwrap();
    let mut marker = std::fs::File::create(marker_path).unwrap();
    marker.write_all(&session.token_id()).unwrap();
    marker.sync_all().unwrap();
    unsafe { libc::_exit(78) }
}

#[test]
fn abrupt_exit_after_token_rotation_revokes_unclaimed_credential_on_retry() {
    let fixture = Fixture::new();
    let initial = initialize(&fixture.0, "rotation_admin", expiry()).unwrap();
    let original_token_id = initial.token_id();
    drop(initial);

    let marker_path = fixture.0.with_extension("rotated-token-id");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bootstrap_child_exits_after_resume_token_rotation",
        ])
        .env("PRDB_TEST_BOOTSTRAP_ROTATION_MARKER", &marker_path)
        .env("PRDB_TEST_BOOTSTRAP_ROTATION_DIRECTORY", &fixture.0)
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(78));
    let unclaimed_token_id: [u8; 16] = std::fs::read(&marker_path)
        .unwrap()
        .try_into()
        .expect("child recorded exactly one rotated token ID");

    let mut retried = resume(&fixture.0, "rotation_admin", expiry()).unwrap();
    assert_ne!(retried.token_id(), unclaimed_token_id);
    assert!(verifier_revoked(retried.database(), original_token_id));
    assert!(verifier_revoked(retried.database(), unclaimed_token_id));
    let mut secret = retried.take_secret().unwrap();
    secret.zeroize();
    let ready = retried.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
    drop(ready);
    let reopened = StorageInstance::open(&fixture.0).unwrap();
    assert!(validate_persisted_records(reopened.database()).is_ok());
}

#[test]
fn ready_storage_instance_can_run_explicit_compaction() {
    let fixture = Fixture::new();
    let mut bootstrap = initialize(&fixture.0, "compact_admin", expiry()).unwrap();
    let mut secret = bootstrap.take_secret().unwrap();
    secret.zeroize();
    let mut ready = bootstrap.acknowledge().unwrap();

    let manager = ready
        .storage_manager(StorageManagerConfig::default())
        .unwrap();
    drop(manager);
    let _ = ready.compact().unwrap();
}

/// Writes an `INDEXES` entry that no validation pass would ever accept (its
/// leading 16 bytes don't match any real index ID in the catalog) directly
/// through the raw `Database` handle, bypassing the normal commit path
/// entirely -- including the `ENGINE_META` update a real commit would also
/// make. This simulates exactly what the clean-shutdown marker is trusting
/// *didn't* happen: a write landing in the file without going through a
/// commit that would have kept `commit_sequence` moving in lockstep.
fn insert_unvalidatable_index_entry(database: &Database) {
    let write = database.begin_write().unwrap();
    {
        let mut table = write.open_table(INDEXES).unwrap();
        let key = vec![0xAB; 33];
        let locator = IndexLocator {
            row_id: [0xCD; 16],
            row_version: 1,
        }
        .encode();
        table.insert(&key[..], &locator[..]).unwrap();
    }
    write.commit().unwrap();
}

#[test]
fn clean_shutdown_marker_skips_revalidation_on_the_next_open() {
    let fixture = Fixture::new();
    let mut bootstrap = initialize(&fixture.0, "clean_shutdown_admin", expiry()).unwrap();
    let mut secret = bootstrap.take_secret().unwrap();
    secret.zeroize();
    let ready = bootstrap.acknowledge().unwrap();

    ready
        .mark_clean_shutdown()
        .expect("a freshly-validated Ready instance must be markable");
    let marker_path = fixture.0.join(".prdb-clean-shutdown");
    assert!(marker_path.exists(), "marker must be written");

    // Corrupt the file in a way `validate_persisted_records` would reject,
    // without touching `ENGINE_META` -- i.e. without moving commit_sequence
    // away from what the marker just recorded.
    insert_unvalidatable_index_entry(ready.database());
    drop(ready);

    assert!(
        StorageInstance::open(&fixture.0).is_ok(),
        "a matching clean-shutdown marker must skip re-validation, even \
         though the underlying data is now invalid"
    );
    assert!(
        !marker_path.exists(),
        "the marker must be consumed (deleted) by the open that read it"
    );
}

#[test]
fn stale_clean_shutdown_marker_falls_back_to_full_validation() {
    let fixture = Fixture::new();
    let mut bootstrap = initialize(&fixture.0, "stale_marker_admin", expiry()).unwrap();
    let mut secret = bootstrap.take_secret().unwrap();
    secret.zeroize();
    let ready = bootstrap.acknowledge().unwrap();

    ready
        .mark_clean_shutdown()
        .expect("a freshly-validated Ready instance must be markable");
    let marker_path = fixture.0.join(".prdb-clean-shutdown");
    assert!(marker_path.exists(), "marker must be written");

    // This time, advance commit_sequence past what the marker recorded in
    // the same write as the corruption -- simulating a real commit having
    // landed since the marker was written. The marker on disk is now
    // stale: it no longer matches the image's current metadata.
    {
        let write = ready.database().begin_write().unwrap();
        {
            let mut meta = write.open_table(ENGINE_META).unwrap();
            let current = meta.get(&b"format"[..]).unwrap().unwrap().value().to_vec();
            let mut metadata = EngineMetadata::decode(&current).unwrap();
            metadata.commit_sequence += 1;
            meta.insert(&b"format"[..], &metadata.encode().unwrap()[..])
                .unwrap();
        }
        write.commit().unwrap();
    }
    insert_unvalidatable_index_entry(ready.database());
    drop(ready);

    assert!(
        StorageInstance::open(&fixture.0).is_err(),
        "a stale clean-shutdown marker must not suppress full validation"
    );
    assert!(
        !marker_path.exists(),
        "a stale marker must still be consumed (deleted), not left for a later open to reuse"
    );
}

#[test]
fn storage_open_rejects_a_truncated_redb_image_and_releases_the_instance_lock() {
    let fixture = Fixture::new();
    let mut session = initialize(&fixture.0, "corruption_admin", expiry()).unwrap();
    let mut secret = session.take_secret().unwrap();
    secret.zeroize();
    drop(session.acknowledge().unwrap());

    let database_path = fixture.0.join("storage.redb");
    let valid_image = std::fs::read(&database_path).unwrap();
    assert!(valid_image.len() > 1);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&database_path)
        .unwrap();
    file.set_len(1).unwrap();
    file.sync_all().unwrap();
    drop(file);

    assert!(
        StorageInstance::open(&fixture.0).is_err(),
        "a truncated redb image must not admit a storage instance"
    );

    std::fs::write(&database_path, valid_image).unwrap();
    let reopened = StorageInstance::open(&fixture.0)
        .expect("failed open must release the lock so a restored image can be reopened");
    assert!(validate_persisted_records(reopened.database()).is_ok());
}

#[test]
fn storage_open_rejects_single_byte_page_corruption_and_releases_the_instance_lock() {
    const REDB_PAGE_SIZE: usize = 4096;
    const PAGE_PROBE_OFFSET: usize = 128;

    let fixture = Fixture::new();
    let mut session = initialize(&fixture.0, "page_corruption_admin", expiry()).unwrap();
    let mut secret = session.take_secret().unwrap();
    secret.zeroize();
    drop(session.acknowledge().unwrap());

    let database_path = fixture.0.join("storage.redb");
    let valid_image = std::fs::read(&database_path).unwrap();
    let mut rejected_corruption = None;
    for page_start in (REDB_PAGE_SIZE..valid_image.len()).step_by(REDB_PAGE_SIZE) {
        let offset = page_start + PAGE_PROBE_OFFSET;
        if offset >= valid_image.len() {
            continue;
        }
        let mut corrupted_image = valid_image.clone();
        corrupted_image[offset] ^= 0x80;
        std::fs::write(&database_path, corrupted_image).unwrap();
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&database_path)
            .unwrap()
            .sync_all()
            .unwrap();

        match StorageInstance::open(&fixture.0) {
            Err(_) => {
                rejected_corruption = Some(offset);
                break;
            }
            Ok(instance) => drop(instance),
        }
        std::fs::write(&database_path, &valid_image).unwrap();
    }

    std::fs::write(&database_path, &valid_image).unwrap();
    let reopened = StorageInstance::open(&fixture.0)
        .expect("corruption rejection must release the instance lock");
    assert!(validate_persisted_records(reopened.database()).is_ok());
    assert!(
        rejected_corruption.is_some(),
        "single-byte changes to every probed redb page were accepted"
    );
}

#[test]
fn bootstrap_cannot_publish_ready_before_secret_transfer() {
    let fixture = Fixture::new();
    let session = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    assert!(session.acknowledge().is_err());

    let mut resumed = resume(&fixture.0, "first_admin", expiry()).unwrap();
    assert_eq!(
        validate_persisted_records(resumed.database()),
        Err(StartupError::NotReady)
    );
    let mut secret = resumed.take_secret().unwrap();
    secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}

#[test]
fn resume_recovers_a_private_directory_before_the_marker_was_written() {
    let fixture = Fixture::new();
    std::fs::create_dir(&fixture.0).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut session = resume(&fixture.0, "first_admin", expiry()).unwrap();
    let mut secret = session.take_secret().unwrap();
    secret.zeroize();
    let ready = session.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}

#[test]
fn resume_recovers_a_redb_file_created_before_the_first_commit() {
    let fixture = Fixture::new();
    std::fs::create_dir(&fixture.0).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(fixture.0.join(".prdb-bootstrap"), b"PRDB-LOCAL-SETUP-1\n").unwrap();
    std::fs::set_permissions(
        fixture.0.join(".prdb-bootstrap"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    drop(Database::create(fixture.0.join("storage.redb")).unwrap());
    std::fs::set_permissions(
        fixture.0.join("storage.redb"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let mut session = resume(&fixture.0, "first_admin", expiry()).unwrap();
    let mut secret = session.take_secret().unwrap();
    secret.zeroize();
    let ready = session.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}

#[test]
fn bootstrap_refuses_unrecognized_files_in_a_selected_directory() {
    let fixture = Fixture::new();
    std::fs::create_dir(&fixture.0).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let note = fixture.0.join("keep.txt");
    std::fs::write(&note, b"existing user data").unwrap();

    assert!(matches!(
        resume(&fixture.0, "first_admin", expiry()),
        Err(BootstrapError::NotPrivate)
    ));
    assert_eq!(std::fs::read(note).unwrap(), b"existing user data");
}

#[test]
fn local_setup_socket_delivers_once_and_publishes_ready_after_acknowledgement() {
    let fixture = Fixture::new();
    let session = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    let expected_token_id = session.token_id();
    let listener = session.bind_setup_listener().unwrap();
    let socket_path = listener.socket_path().to_path_buf();
    assert_eq!(
        std::fs::metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );

    let client = std::thread::spawn(move || {
        let mut stream = UnixStream::connect(socket_path).unwrap();
        let mut handoff = receive_bootstrap_handoff(&mut stream).unwrap();
        assert_eq!(handoff.token_id(), expected_token_id);
        let secret = handoff.take_secret().unwrap();
        handoff.acknowledge_delivery(&mut stream).unwrap();
        secret
    });
    let ready = listener.accept_and_acknowledge(session).unwrap();
    let mut secret = client.join().unwrap();
    assert_eq!(
        verifier_hash(ready.database(), expected_token_id),
        hash_token_secret(&secret)
    );
    secret.zeroize();
    assert!(validate_persisted_records(ready.database()).is_ok());
    assert!(!fixture.0.join(".prdb-setup.sock").exists());
}

#[test]
fn local_setup_socket_disconnect_leaves_initializing_and_resume_rotates_token() {
    let fixture = Fixture::new();
    let session = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    let original_token_id = session.token_id();
    let listener = session.bind_setup_listener().unwrap();
    let socket_path = listener.socket_path().to_path_buf();
    let client = std::thread::spawn(move || {
        let mut stream = UnixStream::connect(socket_path).unwrap();
        let handoff = receive_bootstrap_handoff(&mut stream).unwrap();
        drop(handoff);
    });

    assert!(listener.accept_and_acknowledge(session).is_err());
    client.join().unwrap();
    assert!(!fixture.0.join(".prdb-setup.sock").exists());
    let mut resumed = resume(&fixture.0, "first_admin", expiry()).unwrap();
    assert_ne!(resumed.token_id(), original_token_id);
    let mut secret = resumed.take_secret().unwrap();
    secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}

#[test]
fn resume_removes_a_private_stale_setup_socket_before_rebinding() {
    let fixture = Fixture::new();
    let session = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    drop(session);

    let socket_path = fixture.0.join(".prdb-setup.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(listener);
    assert!(socket_path.exists());

    let mut resumed = resume(&fixture.0, "first_admin", expiry()).unwrap();
    assert!(!socket_path.exists());
    let mut secret = resumed.take_secret().unwrap();
    secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}

#[test]
fn local_setup_socket_rejects_an_acknowledgement_for_another_request() {
    use prdb_engine::bootstrap::SETUP_ACK_OPERATION;

    let fixture = Fixture::new();
    let session = initialize(&fixture.0, "first_admin", expiry()).unwrap();
    let original_token_id = session.token_id();
    let listener = session.bind_setup_listener().unwrap();
    let socket_path = listener.socket_path().to_path_buf();
    let client = std::thread::spawn(move || {
        let mut stream = UnixStream::connect(socket_path).unwrap();
        let mut handoff = read_frame(&mut stream).unwrap().unwrap();
        let request_id = handoff.request_id;
        handoff.payload.zeroize();
        let wrong_request_id = if request_id == u64::MAX {
            request_id - 1
        } else {
            request_id + 1
        };
        write_frame(
            &mut stream,
            &IpcFrame {
                operation: SETUP_ACK_OPERATION,
                request_id: wrong_request_id,
                payload: Vec::new(),
            },
        )
        .unwrap();
    });
    assert!(matches!(
        listener.accept_and_acknowledge(session),
        Err(BootstrapError::InvalidHandoff)
    ));
    client.join().unwrap();

    let mut resumed = resume(&fixture.0, "first_admin", expiry()).unwrap();
    assert_ne!(resumed.token_id(), original_token_id);
    let mut secret = resumed.take_secret().unwrap();
    secret.zeroize();
    let ready = resumed.acknowledge().unwrap();
    assert!(validate_persisted_records(ready.database()).is_ok());
}
