//! F-324 r10 colocation tests (R9-9), failing on the r9 head with their
//! own `R9-9 DEFECT` message.

use super::*;

/// The fixture host with a global `service.d` in `/etc/systemd/system`
/// whose entries are those of the real directory `real`: each read of
/// one goes to [`Host`] (as on a host).
struct GlobalDropins {
    fake: Fake,
    real: PathBuf,
}

const GLOBAL: &str = "/etc/systemd/system/service.d";

impl GlobalDropins {
    fn new(real: &Path) -> Self {
        let mut fake = Fake::default_host();
        fake.dirs
            .insert(pb("/etc/systemd/system"), vec!["service.d".to_owned()]);
        fake.dirs.insert(pb(GLOBAL), Host.list(real));
        Self {
            fake,
            real: real.to_path_buf(),
        }
    }

    fn real(&self, p: &Path) -> Option<PathBuf> {
        p.strip_prefix(GLOBAL).ok().map(|n| self.real.join(n))
    }
}

impl Probe for GlobalDropins {
    fn meta(&self, p: &Path) -> Option<Meta> {
        self.fake.meta(p)
    }
    fn list(&self, dir: &Path) -> Vec<String> {
        self.fake.list(dir)
    }
    fn read(&self, p: &Path) -> io::Result<String> {
        match self.real(p) {
            Some(r) => Host.read(&r),
            None => self.fake.read(p),
        }
    }
    fn read_unit(&self, p: &Path) -> io::Result<String> {
        match self.real(p) {
            Some(r) => Host.read_unit(&r),
            None => self.fake.read_unit(p),
        }
    }
}

fn fifo(p: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        p,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
}

/// [`check_units`] on [`GlobalDropins`] over `real`, given 5 s; a FIFO a
/// blocked read waits on is opened for writing afterwards (it returns).
fn check_in_time(real: &Path) -> Option<Result<(), String>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let dir = real.to_path_buf();
    std::thread::spawn(move || drop(tx.send(check_units(&[], &GlobalDropins::new(&dir)))));
    let got = rx.recv_timeout(std::time::Duration::from_secs(5)).ok();
    if got.is_none() {
        for e in std::fs::read_dir(real).unwrap().filter_map(Result::ok) {
            drop(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(e.path()),
            );
        }
    }
    got
}

/// F-324 R9-9 proof hint: an unrelated FIFO named `scratch` in a global
/// drop-in directory (systemd ignores it: no `.conf`) is skipped at once,
/// unopened; a FIFO named `override.conf` is refused without blocking;
/// a regular `.conf` that changes nothing passes.
#[test]
fn r9_9_global_dropins_are_read_only_when_applicable_and_never_block() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("service.d");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("10-timeout.conf"), "[Service]\nTimeoutSec=5\n").unwrap();
    fifo(&real.join("scratch"));
    let r = check_in_time(&real);
    assert!(
        matches!(r, Some(Ok(()))),
        "R9-9 DEFECT: an ignored FIFO `scratch` in a global drop-in directory blocked or \
         refused the dual-role check: {r:?}"
    );
    fifo(&real.join("override.conf"));
    let r = check_in_time(&real);
    assert!(
        matches!(&r, Some(Err(e)) if e.contains("override.conf") && e.contains("cannot be read")),
        "R9-9 DEFECT: a FIFO `override.conf` in a global drop-in directory blocked or was \
         taken as empty: {r:?}"
    );
}
