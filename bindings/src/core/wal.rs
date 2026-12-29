use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use crossbeam_channel::{bounded, Sender};
use crate::core::format::BDBLogEntry;

const WAL_CHANNEL_CAPACITY: usize = 4096;

enum WalMsg {
    Entry(Vec<u8>),
    Stop,
}

pub struct WALManager {
    sender: Sender<WalMsg>,
    writer: Arc<Mutex<BufWriter<File>>>,
    path: PathBuf,
    stop_signal: Arc<AtomicBool>,
    flush_state: Arc<(Mutex<bool>, Condvar)>,
    writer_thread: Option<thread::JoinHandle<()>>,
    flush_thread: Option<thread::JoinHandle<()>>,
}

impl WALManager {
    pub fn new(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .open(path)?;
            
        file.seek(std::io::SeekFrom::End(0))?;

        let writer = Arc::new(Mutex::new(BufWriter::with_capacity(32 * 1024, file)));
        let stop_signal = Arc::new(AtomicBool::new(false));
        let flush_state = Arc::new((Mutex::new(false), Condvar::new()));

        let (sender, receiver): (Sender<WalMsg>, crossbeam_channel::Receiver<WalMsg>) = bounded(WAL_CHANNEL_CAPACITY);

        let writer_clone = Arc::clone(&writer);
        let writer_flush_state = Arc::clone(&flush_state);

        let writer_thread = thread::spawn(move || {
            while let Ok(msg) = receiver.recv() {
                match msg {
                    WalMsg::Entry(bytes) => {
                        {
                            let mut w = writer_clone.lock().unwrap();
                            let _ = w.write_all(&bytes);
                        }
                        let (lock, cvar) = &*writer_flush_state;
                        let mut dirty = lock.lock().unwrap();
                        if !*dirty {
                            *dirty = true;
                            cvar.notify_one();
                        }
                    }
                    WalMsg::Stop => break,
                }
            }
            while let Ok(msg) = receiver.try_recv() {
                if let WalMsg::Entry(bytes) = msg {
                    let mut w = writer_clone.lock().unwrap();
                    let _ = w.write_all(&bytes);
                }
            }
        });

        let flush_writer = Arc::clone(&writer);
        let flush_stop = Arc::clone(&stop_signal);
        let flush_thread_state = Arc::clone(&flush_state);
        let flush_thread = thread::spawn(move || {
            loop {
                let dirty = {
                    let (lock, cvar) = &*flush_thread_state;
                    let mut guard = lock.lock().unwrap();
                    while !*guard && !flush_stop.load(Ordering::Acquire) {
                        guard = cvar.wait(guard).unwrap();
                    }
                    let was_dirty = *guard;
                    *guard = false;
                    was_dirty
                };
                if dirty {
                    // Coalesce burst writes before flushing and fsyncing once.
                    thread::sleep(Duration::from_millis(5));
                    {
                        let (lock, _) = &*flush_thread_state;
                        let mut guard = lock.lock().unwrap();
                        *guard = false;
                    }
                    let mut w = flush_writer.lock().unwrap();
                    let _ = w.flush();
                    let _ = w.get_ref().sync_all();
                } else if flush_stop.load(Ordering::Acquire) {
                    break;
                }
            }
            let mut w = flush_writer.lock().unwrap();
            let _ = w.flush();
            let _ = w.get_ref().sync_all();
        });

        Ok(Self {
            sender,
            writer,
            path: path.to_path_buf(),
            stop_signal,
            flush_state,
            writer_thread: Some(writer_thread),
            flush_thread: Some(flush_thread),
        })
    }

    pub fn log(&self, entry: &mut BDBLogEntry) -> io::Result<()> {
        let mut buf = Vec::with_capacity(256);
        entry.write(&mut buf)?;
        self.sender.send(WalMsg::Entry(buf)).map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    pub fn read_all(&self) -> io::Result<Vec<BDBLogEntry>> {
        {
            let mut w = self.writer.lock().unwrap();
            w.flush()?;
            w.get_ref().sync_all()?;
        }

        let file = File::open(&self.path)?;
        let mut reader = BufReader::new(file);
        let mut entries = Vec::new();

        while let Ok(entry) = BDBLogEntry::read(&mut reader, crate::core::format::BDB_VERSION) {
            entries.push(entry);
        }

        Ok(entries)
    }

    pub fn truncate(&mut self) -> io::Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.flush()?;
        let file = w.get_mut();
        
        retry_on_permission_denied(|| {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.sync_all()
        })
    }

    pub fn stop_flush_thread(&mut self) {
        if let Some(handle) = self.writer_thread.take() {
            let _ = self.sender.send(WalMsg::Stop);
            let _ = handle.join();
        }
        self.stop_signal.store(true, Ordering::Release);
        self.flush_state.1.notify_all();
        if let Some(handle) = self.flush_thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
fn retry_on_permission_denied<F, T>(mut f: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut attempts = 0;
    loop {
        match f() {
            Ok(res) => return Ok(res),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => {
                if attempts > 0 || e.kind() == io::ErrorKind::PermissionDenied {
                    eprintln!("ZawraDB FATAL Windows Lock Error (WAL) after {} attempts: {}", attempts, e);
                }
                return Err(e);
            }
        }
    }
}

#[cfg(not(windows))]
fn retry_on_permission_denied<F, T>(mut f: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    f()
}

impl Drop for WALManager {
    fn drop(&mut self) {
        self.stop_flush_thread();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use crate::core::format::EntryType;
    use std::io::Write;
    use std::fs::OpenOptions;

    #[test]
    fn test_wal_recovery_graceful_eof() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("test.wal");

        {
            let wal = WALManager::new(&wal_path).unwrap();
            let mut entry = BDBLogEntry::new(EntryType::Insert, b"key1".to_vec(), b"value1".to_vec());
            wal.log(&mut entry).unwrap();
        }

        {
            let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
            file.write_all(b"partial data").unwrap();
        }

        let wal = WALManager::new(&wal_path).unwrap();
        let entries = wal.read_all().unwrap();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, b"key1");
    }

    #[test]
    fn test_wal_truncate_resets_seek_offset_and_replays_cleanly() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("truncate_seek.wal");

        let mut expected_post_bytes = Vec::new();
        {
            let mut wal = WALManager::new(&wal_path).unwrap();

            let mut pre1 = BDBLogEntry::new(EntryType::Insert, b"pre_key_1".to_vec(), b"pre_value_1".to_vec());
            let mut pre2 = BDBLogEntry::new(EntryType::Insert, b"pre_key_2".to_vec(), b"pre_value_2".to_vec());
            wal.log(&mut pre1).unwrap();
            wal.log(&mut pre2).unwrap();

            // Wait until the background writer thread has flushed the pre-truncation records
            // so the underlying file descriptor offset is guaranteed to be > 0.
            let mut pre_flushed = false;
            for _ in 0..500 {
                if wal.read_all().unwrap().len() == 2 {
                    pre_flushed = true;
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            assert!(pre_flushed, "pre-truncation WAL records did not flush in time");
            assert!(
                std::fs::metadata(&wal_path).unwrap().len() > 0,
                "WAL file should be non-empty before truncation"
            );

            wal.truncate().unwrap();
            assert_eq!(
                std::fs::metadata(&wal_path).unwrap().len(),
                0,
                "WAL file should be 0 bytes immediately after truncation"
            );

            let mut post1 = BDBLogEntry::new(EntryType::Insert, b"post_key_1".to_vec(), b"post_value_1".to_vec());
            let mut post2 = BDBLogEntry::new(EntryType::Update, b"post_key_2".to_vec(), b"post_value_2".to_vec());
            post1.write(&mut expected_post_bytes).unwrap();
            post2.write(&mut expected_post_bytes).unwrap();
            wal.log(&mut post1).unwrap();
            wal.log(&mut post2).unwrap();
        }

        let raw = std::fs::read(&wal_path).unwrap();
        assert_eq!(
            raw.len(),
            expected_post_bytes.len(),
            "post-truncation WAL size must match only post-truncation records with no sparse hole"
        );
        assert_ne!(raw[0], 0, "WAL must not start with leading NUL bytes after truncation");
        assert_eq!(raw, expected_post_bytes);

        let wal = WALManager::new(&wal_path).unwrap();
        let entries = wal.read_all().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].entry_type, EntryType::Insert);
        assert_eq!(entries[0].key, b"post_key_1");
        assert_eq!(entries[0].value, b"post_value_1");
        assert_eq!(entries[1].entry_type, EntryType::Update);
        assert_eq!(entries[1].key, b"post_key_2");
        assert_eq!(entries[1].value, b"post_value_2");
    }
}
