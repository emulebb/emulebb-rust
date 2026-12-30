//! Run the real descriptor ceiling experiment only in a disposable test process.
use super::*;
use std::{
    cell::{Cell, RefCell},
    fs::File,
    process::Command,
};
use tokio::net::TcpListener;

#[test]
fn descriptor_shortage_preserves_the_bound_socket() {
    const CHILD: &str = "EMULEBB_TEST_ISOLATED_ACCEPT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let full_name = concat!(
            module_path!(),
            "::descriptor_shortage_preserves_the_bound_socket"
        );
        let (_, name) = full_name.split_once("::").unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("accepted after EMFILE"),
            "child failed: {stdout} {}",
            String::from_utf8_lossy(&result.stderr)
        );
        print!("{stdout}");
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut limits = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: the output points to one writable rlimit.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limits.as_mut_ptr()) };
    assert_eq!(status, 0);
    // SAFETY: getrlimit succeeded.
    let mut limits = unsafe { limits.assume_init() };
    limits.rlim_cur = limits.rlim_cur.min(64);
    // SAFETY: the argument is initialized. Only this child lowers its soft limit.
    let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) };
    assert_eq!(status, 0);
    let limit = descriptor_limit().unwrap();
    assert_eq!(
        inbound_ceiling(),
        Some(limit.saturating_sub(NON_PEER_DESCRIPTORS))
    );

    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let files = RefCell::new(Vec::new());
        loop {
            match File::open("/dev/null") {
                Ok(file) => files.borrow_mut().push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
        }
        let failures = Cell::new(0);
        let mut retry = Retry::default();
        let start = Instant::now();
        let (stream, peer) = tokio::time::timeout(Duration::from_secs(5), retry.accept(|| async {
            let accepted = listener.accept().await;
            if let Err(error) = &accepted {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                let count = failures.get() + 1;
                failures.set(count);
                if count == 2 {
                    let mut slots = files.borrow_mut();
                    let kept = slots.len().saturating_sub(NON_PEER_DESCRIPTORS);
                    slots.truncate(kept);
                }
            }
            accepted
        })).await.unwrap().unwrap();
        assert_eq!(failures.get(), 2);
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert_eq!(stream.local_addr().unwrap(), addr);
        assert_eq!(peer, client.local_addr().unwrap());

        // Exercise the non-peer workload while the remaining slots stay occupied.
        let browser = std::net::TcpStream::connect(control.local_addr().unwrap()).unwrap();
        let (rest, _) = control.accept().await.unwrap();
        let db = rusqlite::Connection::open(dir.path().join("metadata.sqlite")).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE probe(n); INSERT INTO probe VALUES(1);").unwrap();
        let file = File::create(dir.path().join("part.bin")).unwrap();
        assert_eq!(db.query_row("SELECT n FROM probe", [], |r| r.get::<_, i32>(0)).unwrap(), 1);
        drop((browser, rest, file));
        println!("accepted after EMFILE with soft limit {limit} in {:?}, control socket, SQLite and payload open succeeded", start.elapsed());
    });
}
