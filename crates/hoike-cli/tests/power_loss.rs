//! Power is lost during an installation; the node must come back on its
//! own, and must not go back to an older generation.
//!
//! Killing the process (`crash_points.rs`) does not test this: what a dead
//! process wrote is still in the page cache. A power cut also discards
//! whatever was not yet forced to disk. This test reconstructs the
//! directories a power cut could leave and checks every one of them.
//!
//! How:
//!
//! 1. `hoike import` runs under `strace`, which records each system call
//!    that changes the node's files: create, write, fsync, rename, unlink,
//!    mkdir.
//! 2. The calls are replayed into a model that tracks, for every point in
//!    the run, what is durable and what is only in memory. The model is the
//!    strict reading of POSIX, stricter than ext4 or XFS behave:
//!    - file contents are durable up to the file's last `fsync`;
//!    - a name — a new file, a rename, a removal, a new directory — is
//!      durable only once its *directory* has been `fsync`ed. Syncing the
//!      file does not make its name durable.
//! 3. For a cut after each call, every state the model allows is produced:
//!    each directory keeps any prefix of its unsynced name changes, and each
//!    file with unsynced contents is tried cut back to what was synced, cut
//!    halfway, complete, and at full length with the unsynced part zeroed.
//! 4. Each distinct state is written to a fresh directory and put through
//!    [`durability_support::check_recovery`].
//!
//! Once the import has returned success, every possible state must hold the
//! new generation.
//!
//! The model does not cover storage that acknowledges a flush it has not
//! performed, and it trusts `strace` to show every call. `strace` is outside
//! software: without it the tests skip with a note, and fail instead when
//! `HOIKE_REQUIRE_STRACE` is set (CI).

mod durability_support;

use durability_support::{Material, Node, check_recovery, text};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The directories an installation writes to, relative to the node.
const TRACKED: [&str; 2] = ["state", "bundles"];

fn strace_available() -> bool {
    // `strace true` also fails where the container forbids ptrace.
    let works = Command::new("strace")
        .args(["-o", "/dev/null", "true"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if !works {
        if std::env::var_os("HOIKE_REQUIRE_STRACE").is_some() {
            panic!("HOIKE_REQUIRE_STRACE is set but strace cannot trace a process here");
        }
        eprintln!("SKIPPED: strace is not available; the power-loss replay did not run");
    }
    works
}

// ── The recorded system calls ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    /// A file that did not exist was created.
    Create(String),
    /// `n` bytes were appended to the file.
    Write(String, u64),
    /// `fsync` or `fdatasync` of a file or of a directory.
    Sync(String),
    Rename(String, String),
    Unlink(String),
    Mkdir(String),
}

/// The strings in double quotes on a strace line.
fn quoted(line: &str) -> Vec<String> {
    line.split('"')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect()
}

/// The `<path>` strace prints after the first file descriptor argument.
fn first_fd_path(line: &str) -> Option<String> {
    let args = &line[line.find('(')? + 1..];
    let open = args.find('<')?;
    // Only an annotation on the first argument counts.
    if args[..open].contains(',') {
        return None;
    }
    let close = args[open..].find('>')?;
    Some(args[open + 1..open + close].to_string())
}

fn return_value(line: &str) -> Option<i64> {
    let tail = line.rsplit_once(" = ")?.1;
    tail.split(|c: char| !(c.is_ascii_digit() || c == '-'))
        .next()?
        .parse()
        .ok()
}

/// Parse the strace log into the calls that touched the tracked directories.
fn parse(log: &str, node: &Path) -> Vec<Call> {
    let relative = |path: &str| -> Option<String> {
        let absolute = if path.starts_with('/') {
            PathBuf::from(path)
        } else {
            node.join(path)
        };
        let inside = absolute.strip_prefix(node).ok()?.to_str()?.to_string();
        TRACKED
            .iter()
            .any(|dir| inside == *dir || inside.starts_with(&format!("{dir}/")))
            .then_some(inside)
    };
    let mut calls = Vec::new();
    let mut existing: BTreeSet<String> = BTreeSet::new();
    for dir in TRACKED {
        walk(&node.join(dir), &mut |path, _| {
            existing.insert(path.strip_prefix(node).unwrap().to_str().unwrap().into());
        });
    }
    // With several threads strace splits a call that another thread
    // interrupts into `... <unfinished ...>` and `<... name resumed> ...`.
    // Join the halves; the call takes its place where it completed.
    let mut unfinished: HashMap<String, String> = HashMap::new();
    let mut joined = Vec::new();
    for line in log.lines() {
        let Some((pid, rest)) = line.split_once(' ') else {
            continue;
        };
        let rest = rest.trim_start();
        if let Some(start) = rest.strip_suffix("<unfinished ...>") {
            unfinished.insert(pid.to_string(), start.trim_end().to_string());
        } else if rest.starts_with("<... ") {
            let end = rest
                .split_once("resumed>")
                .map(|(_, end)| end)
                .unwrap_or("");
            let start = unfinished.remove(pid).unwrap_or_default();
            joined.push(format!("{pid} {start}{end}"));
        } else {
            joined.push(line.to_string());
        }
    }
    for line in &joined {
        let line = line.as_str();
        let Some((_pid, rest)) = line.split_once(' ') else {
            continue;
        };
        let rest = rest.trim_start();
        let name = rest.split('(').next().unwrap_or("");
        let touches_node = line.contains(node.to_str().unwrap())
            || quoted(line).iter().any(|p| relative(p).is_some());
        let Some(ret) = return_value(line) else {
            continue;
        };
        if ret < 0 {
            continue;
        }
        match name {
            "openat" | "open" | "creat" => {
                let paths = quoted(line);
                let Some(path) = paths.first().and_then(|p| relative(p)) else {
                    continue;
                };
                let creates = name == "creat" || line.contains("O_CREAT");
                assert!(
                    !line.contains("O_TRUNC") || !existing.contains(&path),
                    "an existing file was truncated in place: {line}"
                );
                if creates && existing.insert(path.clone()) {
                    calls.push(Call::Create(path));
                }
            }
            "write" | "pwrite64" | "writev" => {
                if let Some(path) = first_fd_path(line).and_then(|p| relative(&p)) {
                    assert_eq!(name, "write", "only appending writes are modelled: {line}");
                    calls.push(Call::Write(path, ret as u64));
                }
            }
            "fsync" | "fdatasync" => {
                let path = first_fd_path(line);
                if path.as_deref().map(Path::new) == Some(node) {
                    // The node directory itself: the parent of `state` and
                    // `bundles`.
                    calls.push(Call::Sync(String::new()));
                } else if let Some(path) = path.and_then(|p| relative(&p)) {
                    calls.push(Call::Sync(path));
                }
            }
            "rename" | "renameat" | "renameat2" => {
                let paths = quoted(line);
                assert_eq!(paths.len(), 2, "{line}");
                match (relative(&paths[0]), relative(&paths[1])) {
                    (Some(from), Some(to)) => {
                        existing.remove(&from);
                        existing.insert(to.clone());
                        calls.push(Call::Rename(from, to));
                    }
                    (None, None) => {}
                    _ => panic!("a rename crossed the tracked directories: {line}"),
                }
            }
            "unlink" | "unlinkat" => {
                if let Some(path) = quoted(line).first().and_then(|p| relative(p)) {
                    existing.remove(&path);
                    calls.push(Call::Unlink(path));
                }
            }
            "mkdir" | "mkdirat" => {
                if let Some(path) = quoted(line).first().and_then(|p| relative(p)) {
                    existing.insert(path.clone());
                    calls.push(Call::Mkdir(path));
                }
            }
            "rmdir" | "ftruncate" | "truncate" | "link" | "linkat" | "symlink" | "symlinkat" => {
                assert!(!touches_node, "a call the replay does not model: {line}");
            }
            _ => {}
        }
    }
    calls
}

fn walk(dir: &Path, visit: &mut dyn FnMut(&Path, bool)) {
    if !dir.is_dir() {
        return;
    }
    visit(dir, true);
    for entry in fs::read_dir(dir).unwrap().flatten() {
        if entry.path().is_dir() {
            walk(&entry.path(), visit);
        } else {
            visit(&entry.path(), false);
        }
    }
}

// ── The model ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Entry {
    Dir,
    /// Index into [`Model::files`].
    File(usize),
}

/// A change to the names in one directory that no `fsync` of that directory
/// has covered yet.
#[derive(Debug, Clone)]
enum NameChange {
    Add(String, Entry),
    Remove(String),
    Rename(String, String),
}

#[derive(Debug, Clone, Default)]
struct FileData {
    /// Bytes written so far, and how many of them an `fsync` has covered.
    written: u64,
    synced: u64,
    /// The file's complete contents, known once the run is over.
    contents: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct Model {
    files: Vec<FileData>,
    /// What the running process sees.
    live: BTreeMap<String, Entry>,
    /// The names that are durable.
    durable: BTreeMap<String, Entry>,
    /// Per directory, the name changes not yet durable, in order.
    pending: BTreeMap<String, Vec<NameChange>>,
}

fn parent(path: &str) -> String {
    path.rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default()
}

fn apply_name_change(names: &mut BTreeMap<String, Entry>, change: &NameChange) {
    match change {
        NameChange::Add(path, entry) => {
            names.insert(path.clone(), *entry);
        }
        NameChange::Remove(path) => {
            names.remove(path);
        }
        NameChange::Rename(from, to) => {
            if let Some(entry) = names.remove(from) {
                names.insert(to.clone(), entry);
            }
        }
    }
}

impl Model {
    /// The model of a node directory as it stands, all of it durable.
    fn of(node: &Path) -> Model {
        let mut model = Model::default();
        for dir in TRACKED {
            walk(&node.join(dir), &mut |path, is_dir| {
                let name = path
                    .strip_prefix(node)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                let entry = if is_dir {
                    Entry::Dir
                } else {
                    let contents = fs::read(path).unwrap();
                    model.files.push(FileData {
                        written: contents.len() as u64,
                        synced: contents.len() as u64,
                        contents,
                    });
                    Entry::File(model.files.len() - 1)
                };
                model.live.insert(name.clone(), entry);
                model.durable.insert(name, entry);
            });
        }
        model
    }

    fn file(&mut self, path: &str) -> &mut FileData {
        match self.live.get(path) {
            Some(Entry::File(id)) => &mut self.files[*id],
            other => panic!("{path} is not a file in the model: {other:?}"),
        }
    }

    fn change(&mut self, change: NameChange, dir: String) {
        apply_name_change(&mut self.live, &change);
        self.pending.entry(dir).or_default().push(change);
    }

    fn apply(&mut self, call: &Call) {
        match call {
            Call::Create(path) => {
                self.files.push(FileData::default());
                let entry = Entry::File(self.files.len() - 1);
                self.change(NameChange::Add(path.clone(), entry), parent(path));
            }
            Call::Write(path, n) => self.file(path).written += n,
            Call::Sync(path) => match self
                .live
                .get(path)
                .or(path.is_empty().then_some(&Entry::Dir))
            {
                Some(Entry::File(id)) => {
                    let file = &mut self.files[*id];
                    file.synced = file.written;
                }
                Some(Entry::Dir) => {
                    for change in self.pending.remove(path).unwrap_or_default() {
                        apply_name_change(&mut self.durable, &change);
                    }
                }
                None => panic!("fsync of {path}, which the model does not have"),
            },
            Call::Rename(from, to) => {
                assert_eq!(parent(from), parent(to), "a rename across directories");
                self.change(NameChange::Rename(from.clone(), to.clone()), parent(from));
            }
            Call::Unlink(path) => self.change(NameChange::Remove(path.clone()), parent(path)),
            Call::Mkdir(path) => {
                self.change(NameChange::Add(path.clone(), Entry::Dir), parent(path))
            }
        }
    }

    /// Every directory tree a power cut at this moment could leave: path →
    /// `None` for a directory, the bytes for a file.
    fn crash_states(&self) -> Vec<BTreeMap<String, Option<Vec<u8>>>> {
        // Each directory keeps some prefix of its pending name changes.
        let mut namespaces = vec![self.durable.clone()];
        for changes in self.pending.values() {
            let mut next = Vec::new();
            for names in &namespaces {
                let mut names = names.clone();
                next.push(names.clone());
                for change in changes {
                    apply_name_change(&mut names, change);
                    next.push(names.clone());
                }
            }
            namespaces = next;
        }

        let mut states = Vec::new();
        for names in namespaces {
            // A name under a directory that did not survive is gone with it.
            let reachable: BTreeMap<&String, &Entry> = names
                .iter()
                .filter(|(path, _)| {
                    let mut dir = parent(path);
                    loop {
                        if dir.is_empty() {
                            return true;
                        }
                        if names.get(&dir) != Some(&Entry::Dir) {
                            return false;
                        }
                        dir = parent(&dir);
                    }
                })
                .collect();
            let mut variants: Vec<BTreeMap<String, Option<Vec<u8>>>> = vec![BTreeMap::new()];
            for (path, entry) in reachable {
                let choices: Vec<Option<Vec<u8>>> = match entry {
                    Entry::Dir => vec![None],
                    Entry::File(id) => {
                        let file = &self.files[*id];
                        let (synced, written) = (file.synced as usize, file.written as usize);
                        let mut contents = vec![file.contents[..synced].to_vec()];
                        if written > synced {
                            let half = synced + (written - synced) / 2;
                            contents.push(file.contents[..half].to_vec());
                            contents.push(file.contents[..written].to_vec());
                            let mut zeroed = file.contents[..synced].to_vec();
                            zeroed.resize(written, 0);
                            contents.push(zeroed);
                        }
                        contents.into_iter().map(Some).collect()
                    }
                };
                let mut next = Vec::new();
                for variant in &variants {
                    for choice in &choices {
                        let mut variant = variant.clone();
                        variant.insert(path.clone(), choice.clone());
                        next.push(variant);
                    }
                }
                variants = next;
            }
            states.extend(variants);
        }
        states
    }
}

// ── The run ─────────────────────────────────────────────────────────────────

struct Replay {
    calls: Vec<Call>,
    /// For a cut after `n` calls (index `n`), the states it could leave.
    states: Vec<Vec<BTreeMap<String, Option<Vec<u8>>>>>,
}

/// When a traced `hoike` run ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// It runs to completion and must succeed.
    Exit,
    /// It is killed as it enters this `fsync` (counted from 1) — a crash,
    /// not a power cut: what it wrote stays in the page cache for the next
    /// run.
    KillAtSync(u32),
    /// A server: it is killed once it accepts connections.
    KillWhenListening,
}

/// One `hoike` run under strace, as the calls it made on the node's files.
fn traced(node: &Node, args: &[&str], stop: Stop, model: &Model) -> Vec<Call> {
    let log = node.dir.join("strace.log");
    let mut command = Command::new("strace");
    command
        .current_dir(&node.dir)
        .args(["-f", "-y", "-qq", "-o"])
        .arg(&log)
        .args([
            "-e",
            "trace=open,openat,creat,write,pwrite64,writev,fsync,fdatasync,rename,renameat,\
             renameat2,unlink,unlinkat,mkdir,mkdirat,rmdir,ftruncate,truncate,link,linkat,\
             symlink,symlinkat",
        ]);
    if let Stop::KillAtSync(n) = stop {
        command.args(["-e", &format!("inject=fsync:signal=KILL:when={n}")]);
    }
    command
        .arg(env!("CARGO_BIN_EXE_hoike"))
        .args(args)
        .env("RUST_LOG", "error")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().unwrap();
    if stop == Stop::KillWhenListening {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], node.port));
        while std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200))
            .is_err()
        {
            assert!(
                child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
                "the traced server did not start listening"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // Kill the server, not strace: strace then writes out its log.
        let traced =
            fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id())).unwrap();
        for pid in traced.split_whitespace() {
            Command::new("kill").args(["-9", pid]).status().unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        stop == Stop::Exit,
        "traced `hoike {args:?}` ({stop:?}): {}",
        text(&out)
    );
    // strace does not log the fsync the process was killed in. Whether the
    // kernel carried it out before the process died is unknown; leaving it
    // out assumes it did not, which is the less durable case.
    let calls = parse_against(&fs::read_to_string(&log).unwrap(), &node.dir, model);
    fs::remove_file(&log).unwrap();
    calls
}

/// Run each of `runs` under strace, one after the other, and work out
/// every state a power cut at any point in the sequence could leave.
fn record(node: &Node, runs: &[(Vec<&str>, Stop)]) -> Replay {
    let mut model = Model::of(&node.dir);
    let mut calls = Vec::new();
    let mut seen = model.clone();
    // Contents by file, read after each run: a later run may replace a
    // file an earlier one left.
    let mut contents: Vec<Vec<u8>> = model.files.iter().map(|f| f.contents.clone()).collect();
    for (args, stop) in runs {
        let run = traced(node, args, *stop, &seen);
        for call in &run {
            seen.apply(call);
        }
        calls.extend(run);
        contents.resize(seen.files.len(), Vec::new());
        for (path, entry) in &seen.live {
            if let Entry::File(id) = entry {
                let on_disk = fs::read(node.dir.join(path)).unwrap();
                assert_eq!(
                    on_disk.len() as u64,
                    seen.files[*id].written,
                    "{path}: the model's size disagrees with the file"
                );
                contents[*id] = on_disk;
            }
        }
    }
    // A file created and removed within one run was never read; any bytes
    // of the right length stand in for it.
    for (id, file) in seen.files.iter().enumerate() {
        contents[id].resize(file.written as usize, 0);
    }

    // Replay again, producing the states a cut after each call could leave.
    let mut states = vec![model.crash_states()];
    for call in &calls {
        model.apply(call);
        for (id, file) in model.files.iter_mut().enumerate() {
            file.contents = contents[id].clone();
        }
        states.push(model.crash_states());
    }
    Replay { calls, states }
}

/// [`parse`], but with "what already existed" taken from the model built
/// before the import ran rather than from the directory afterwards.
fn parse_against(log: &str, node: &Path, before: &Model) -> Vec<Call> {
    let scratch = tempfile::tempdir().unwrap();
    for (path, entry) in &before.live {
        let target = scratch.path().join(path);
        match entry {
            Entry::Dir => fs::create_dir_all(&target).unwrap(),
            Entry::File(_) => {
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::write(&target, b"").unwrap();
            }
        }
    }
    let rewritten = log.replace(node.to_str().unwrap(), scratch.path().to_str().unwrap());
    parse(&rewritten, scratch.path())
}

fn materialize(state: &BTreeMap<String, Option<Vec<u8>>>, dir: &Path) {
    for (path, contents) in state {
        let target = dir.join(path);
        match contents {
            None => fs::create_dir_all(&target).unwrap(),
            Some(bytes) => {
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::write(&target, bytes).unwrap();
            }
        }
    }
}

/// Write every distinct state of `replay` to a fresh node directory and
/// run `check` on it. `check` returns whether that state holds the outcome
/// the traced sequence was after.
///
/// Then: no going back. Once every state a cut could leave holds the
/// outcome, every later cut must too — and at the latest the cut after the
/// last call, when the last command has returned success, must.
fn examine(
    replay: &Replay,
    recorded: &Node,
    material: &Material,
    scratch: &Path,
    check: impl Fn(&Node, &str) -> bool + Sync,
) {
    // Many cut points leave the same state; check each distinct one once.
    let mut distinct: Vec<&BTreeMap<String, Option<Vec<u8>>>> = Vec::new();
    let mut index: HashMap<&BTreeMap<String, Option<Vec<u8>>>, usize> = HashMap::new();
    let mut per_cut: Vec<BTreeSet<usize>> = Vec::new();
    for states in &replay.states {
        let mut ids = BTreeSet::new();
        for state in states {
            let id = *index.entry(state).or_insert_with(|| {
                distinct.push(state);
                distinct.len() - 1
            });
            ids.insert(id);
        }
        per_cut.push(ids);
    }

    let describe = |id: usize| -> String {
        let cut = per_cut.iter().position(|ids| ids.contains(&id)).unwrap();
        let after = match cut {
            0 => "before the first call".to_string(),
            n => format!(
                "after call {n} of {}: {:?}",
                replay.calls.len(),
                replay.calls[n - 1]
            ),
        };
        let listing: Vec<String> = distinct[id]
            .iter()
            .map(|(path, c)| match c {
                None => format!("{path}/"),
                Some(bytes) => format!("{path} ({} bytes)", bytes.len()),
            })
            .collect();
        format!("power cut {after}; left: {listing:?}")
    };

    // Check the states on a few threads; each needs several server starts.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outcomes: Vec<std::sync::Mutex<Option<bool>>> = distinct
        .iter()
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let id = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if id >= distinct.len() {
                        return;
                    }
                    let dir = scratch.join(format!("state-{id}"));
                    let recovered = Node::at(&dir, material);
                    for entry in fs::read_dir(&recorded.dir).unwrap().flatten() {
                        let name = entry.file_name();
                        if name.to_string_lossy().starts_with("incoming-") {
                            fs::copy(entry.path(), dir.join(&name)).unwrap();
                        }
                    }
                    materialize(distinct[id], &dir);
                    *outcomes[id].lock().unwrap() = Some(check(&recovered, &describe(id)));
                    fs::remove_dir_all(&dir).unwrap();
                }
            });
        }
    });
    let reached = |id: usize| outcomes[id].lock().unwrap().expect("checked");

    let mut settled = None;
    for (cut, ids) in per_cut.iter().enumerate() {
        if ids.iter().all(|id| reached(*id)) {
            settled.get_or_insert(cut);
        } else if let Some(since) = settled {
            let id = *ids.iter().find(|id| !reached(**id)).unwrap();
            panic!(
                "the outcome was durable after call {since} and lost again: {}",
                describe(id)
            );
        }
    }
    let Some(settled) = settled else {
        let id = *per_cut
            .last()
            .unwrap()
            .iter()
            .find(|id| !reached(**id))
            .unwrap();
        panic!(
            "after the last command returned success a power cut can still undo it: {}",
            describe(id)
        );
    };
    if std::env::var_os("HOIKE_POWER_LOSS_SHOW_CALLS").is_some() {
        for (n, call) in replay.calls.iter().enumerate() {
            eprintln!("  call {}: {call:?}", n + 1);
        }
    }
    eprintln!(
        "power-loss replay: {} calls, {} distinct states checked, outcome durable after call \
         {settled}",
        replay.calls.len(),
        distinct.len(),
    );
}

/// Cut the power at every point of an import of `new` on a node holding
/// `installed`, and check every state that could be left.
fn cut_everywhere(installed: &[u64], new: u64) {
    cut_everywhere_after_kills(installed, new, &[]);
}

/// The same, where the import first dies at each `fsync` in `kills` and is
/// retried. A retry finds files the dead process left and must not take
/// their durability for granted.
fn cut_everywhere_after_kills(installed: &[u64], new: u64, kills: &[u32]) {
    if !strace_available() {
        return;
    }
    let material = Material::new();
    let old = installed.last().copied();
    let scratch = tempfile::tempdir().unwrap();
    let node = Node::at(&scratch.path().join("recorded"), &material);
    node.init_state();
    for epoch in installed {
        let out = node.import(*epoch, &[]);
        assert!(out.status.success(), "setup import: {}", text(&out));
    }
    let bundle = node.incoming(new);
    let import = Node::import_args(&bundle).to_vec();
    let mut runs: Vec<(Vec<&str>, Stop)> = kills
        .iter()
        .map(|n| (import.clone(), Stop::KillAtSync(*n)))
        .collect();
    runs.push((import.clone(), Stop::Exit));
    let replay = record(&node, &runs);
    examine(
        &replay,
        &node,
        &material,
        scratch.path(),
        |recovered, context| check_recovery(recovered, old, new, false, context) == Some(new),
    );
}

#[test]
fn first_installation_survives_a_power_cut_at_every_point() {
    cut_everywhere(&[], 1);
}

#[test]
fn replacing_a_generation_survives_a_power_cut_at_every_point() {
    cut_everywhere(&[1], 2);
}

#[test]
fn a_later_generation_survives_a_power_cut_at_every_point() {
    cut_everywhere(&[1, 2], 3);
}

/// An import has six `fsync` calls: file and directory for the snapshot,
/// the descriptor and the published bundle. Kill it at each, retry, and
/// cut the power anywhere in either attempt.
#[test]
fn a_retried_installation_survives_a_power_cut_at_every_point() {
    for kill in 1..=6 {
        cut_everywhere_after_kills(&[1], 2, &[kill]);
    }
}

/// Two failed attempts before the one that completes.
#[test]
fn a_twice_retried_installation_survives_a_power_cut_at_every_point() {
    cut_everywhere_after_kills(&[1], 2, &[2, 2]);
    cut_everywhere_after_kills(&[1], 2, &[2, 4]);
    cut_everywhere_after_kills(&[], 1, &[2, 6]);
}

/// A directory hoike creates must itself survive: `init-state` makes the
/// state directory, and the first import puts the rollback marks in it. On
/// a node directory holding only its configuration, run both and cut the
/// power anywhere.
#[test]
fn a_new_state_directory_survives_a_power_cut_at_every_point() {
    if !strace_available() {
        return;
    }
    let material = Material::new();
    let scratch = tempfile::tempdir().unwrap();
    let node = Node::at(&scratch.path().join("recorded"), &material);
    let bundle = node.incoming(1);
    let replay = record(
        &node,
        &[
            (vec!["init-state", "--config", "hoike.toml"], Stop::Exit),
            (Node::import_args(&bundle).to_vec(), Stop::Exit),
        ],
    );
    examine(
        &replay,
        &node,
        &material,
        scratch.path(),
        |recovered, context| {
            // A cut before `init-state` finished may leave no state at all, or
            // a state directory without a state file. Initializing again must
            // then work: nothing was ever recorded there.
            let initialized = recovered.dir.join("state/state.json").exists();
            if !initialized {
                let out = recovered.hoike(&["init-state", "--config", "hoike.toml"], &[]);
                assert!(
                    out.status.success(),
                    "{context}: init-state could not be repeated: {}",
                    text(&out)
                );
            }
            let recorded = check_recovery(recovered, None, 1, false, context);
            initialized && recorded == Some(1)
        },
    );
}

/// A running node admits a newer bundle found at its configured path —
/// what a signer does after writing one, and what an edge does when a
/// bundle is delivered to it. The bundle is in place and durable; the
/// server starts, records it and is killed. Cut the power anywhere.
#[test]
fn admitting_a_delivered_bundle_survives_a_power_cut_at_every_point() {
    if !strace_available() {
        return;
    }
    let material = Material::new();
    let scratch = tempfile::tempdir().unwrap();
    let node = Node::at(&scratch.path().join("recorded"), &material);
    node.init_state();
    let out = node.import(1, &[]);
    assert!(out.status.success(), "setup import: {}", text(&out));
    let delivered = node.incoming(2);
    fs::copy(node.dir.join(&delivered), node.dir.join("bundles/test.ahu")).unwrap();

    let replay = record(
        &node,
        &[(
            vec!["serve", "--config", "hoike.toml"],
            Stop::KillWhenListening,
        )],
    );
    assert!(
        replay
            .calls
            .iter()
            .any(|c| matches!(c, Call::Rename(_, to) if to == "state/state.json")),
        "the server did not record the delivered bundle: {:?}",
        replay.calls
    );
    examine(
        &replay,
        &node,
        &material,
        scratch.path(),
        |recovered, context| check_recovery(recovered, Some(1), 2, true, context) == Some(2),
    );
}

// ── The model itself ────────────────────────────────────────────────────────

/// The model must be able to find a missing directory sync, or passing it
/// means nothing: the same write without the final directory `fsync` has a
/// state in which the new file is not there.
#[test]
fn the_model_sees_a_rename_that_was_never_made_durable() {
    let mut model = Model::default();
    model.live.insert("state".into(), Entry::Dir);
    model.durable.insert("state".into(), Entry::Dir);
    let calls = [
        Call::Create("state/t.tmp".into()),
        Call::Write("state/t.tmp".into(), 4),
        Call::Sync("state/t.tmp".into()),
        Call::Rename("state/t.tmp".into(), "state/final".into()),
    ];
    for call in &calls {
        model.apply(call);
    }
    model.files[0].contents = b"data".to_vec();
    let states = model.crash_states();
    assert!(states.iter().any(|s| !s.contains_key("state/final")));
    assert!(states.iter().any(|s| s.contains_key("state/t.tmp")));
    assert!(
        states
            .iter()
            .any(|s| s.get("state/final") == Some(&Some(b"data".to_vec())))
    );

    model.apply(&Call::Sync("state".into()));
    let states = model.crash_states();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].get("state/final"), Some(&Some(b"data".to_vec())));
}

/// Unsynced contents are tried short, complete and zeroed.
#[test]
fn the_model_cuts_back_unsynced_contents() {
    let mut model = Model::default();
    model.live.insert("state".into(), Entry::Dir);
    model.durable.insert("state".into(), Entry::Dir);
    for call in [
        Call::Create("state/f".into()),
        Call::Write("state/f".into(), 4),
        Call::Sync("state/f".into()),
        Call::Sync("state".into()),
        Call::Write("state/f".into(), 4),
    ] {
        model.apply(&call);
    }
    model.files[0].contents = b"datamore".to_vec();
    let seen: BTreeSet<Vec<u8>> = model
        .crash_states()
        .into_iter()
        .map(|s| s["state/f"].clone().unwrap())
        .collect();
    let expected: BTreeSet<Vec<u8>> = [
        b"data".to_vec(),
        b"datamo".to_vec(),
        b"datamore".to_vec(),
        b"data\0\0\0\0".to_vec(),
    ]
    .into();
    assert_eq!(seen, expected);
}

/// A new directory whose parent was never synced takes its files with it.
#[test]
fn the_model_loses_a_directory_whose_parent_was_not_synced() {
    let mut model = Model::default();
    model.live.insert("state".into(), Entry::Dir);
    model.durable.insert("state".into(), Entry::Dir);
    for call in [
        Call::Mkdir("state/generations".into()),
        Call::Create("state/generations/a".into()),
        Call::Sync("state/generations/a".into()),
        Call::Sync("state/generations".into()),
    ] {
        model.apply(&call);
    }
    let states = model.crash_states();
    assert!(
        states.iter().any(|s| s.len() == 1),
        "the directory entry was never synced in its parent: {states:?}"
    );
}
