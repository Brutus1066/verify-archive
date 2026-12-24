//! Unpacks an archive that came out of the check well. Nothing that exists is touched: the
//! folder is new or empty, every file is made new, and links are made last, when nothing can
//! be written through them any more.

use crate::entry::{Entry, Kind, Sink};
use crate::finding::Answer;
use crate::names::{Split, split};
use crate::{Check, Limits, check_reader, inner_name, open};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Unpacked {
    pub files: u64,
    pub folders: u64,
    pub links: u64,
    pub bytes: u64,
    /// Entries that were not unpacked, and why.
    pub left_out: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct Failed {
    pub why: String,
    /// What is in the folder all the same.
    pub written: u64,
}

impl Failed {
    fn early(why: impl Into<String>) -> Self {
        Self { why: why.into(), written: 0 }
    }
}

/// What the path of the archive says about where it came from. Windows keeps that beside the
/// file, and warns before it opens a file from the internet.
fn origin(archive: &Path) -> Option<Vec<u8>> {
    if !cfg!(windows) {
        return None;
    }
    fs::read(origin_path(archive)).ok().filter(|mark| mark.len() < 1 << 16)
}

fn origin_path(file: &Path) -> PathBuf {
    let mut path = file.as_os_str().to_owned();
    path.push(":Zone.Identifier");
    path.into()
}

/// Why Windows cannot have a file of this name, or would give it another one.
fn windows_refuses(part: &str) -> Option<&'static str> {
    if part.contains(|c: char| c < ' ' || r#"<>:"|?*\"#.contains(c)) {
        Some("Windows does not allow a character in its name")
    } else if part.ends_with(['.', ' ']) {
        Some("Windows would drop the dot or space at the end of its name")
    } else if crate::names::is_reserved(part) {
        Some("Windows keeps its name for a device")
    } else {
        None
    }
}

struct Writer<'a> {
    root: &'a Path,
    how: Split,
    check: &'a Check,
    /// Where each entry goes, by its number. None when it is left out.
    places: Vec<Option<PathBuf>>,
    origin: Option<Vec<u8>>,
    now: Option<(File, PathBuf, usize)>,
    now_size: u64,
    done: Unpacked,
}

impl Writer<'_> {
    fn plan(&mut self) {
        let mut taken = HashSet::new();
        for entry in &self.check.entries {
            let parts = split(&entry.name, self.how);
            let mut refuse = |why: &str| self.done.left_out.push((entry.name.clone(), why.to_owned()));
            let place = if parts.is_empty() {
                None // the folder itself
            } else if parts.contains(&"..") || parts.iter().any(|p| p.contains(['/', '\0'])) {
                refuse("its name leads outside the folder");
                None
            } else if let Some(why) = parts.iter().copied().filter(|_| cfg!(windows)).find_map(windows_refuses) {
                refuse(why);
                None
            } else if entry.kind == Kind::Special {
                refuse("it is a device, pipe or socket");
                None
            } else if entry.kind != Kind::Folder && !taken.insert(parts.join("/")) {
                refuse("it appears more than once, and the first one was kept");
                None
            } else {
                Some(parts.iter().fold(self.root.to_owned(), |path, part| path.join(part)))
            };
            self.places.push(place);
        }
    }

    fn leave_out(&mut self, index: usize, why: &str) {
        self.places[index] = None;
        self.done.left_out.push((self.check.entries[index].name.clone(), why.to_owned()));
    }

    /// Links and folders, when all files are there.
    fn finish(&mut self) -> io::Result<()> {
        let check = self.check;
        for (index, entry) in check.entries.iter().enumerate() {
            let Some(place) = self.places[index].clone() else { continue };
            match &entry.kind {
                Kind::Folder => match fs::create_dir_all(&place) {
                    Ok(()) => self.done.folders += 1,
                    Err(e) if is_taken(&e) => self.leave_out(index, TAKEN),
                    Err(e) => return Err(e),
                },
                Kind::HardLink(target) => {
                    let to = split(target, self.how).iter().fold(self.root.to_owned(), |path, part| path.join(part));
                    if !to.is_file() {
                        self.leave_out(index, "the file it is a second name for was not unpacked");
                        continue;
                    }
                    make_parent(&place)?;
                    if place.symlink_metadata().is_ok() {
                        self.leave_out(index, TAKEN);
                        continue;
                    }
                    if fs::hard_link(&to, &place).is_err() {
                        fs::copy(&to, &place)?;
                    }
                    self.done.files += 1;
                }
                _ => {}
            }
        }
        for (index, entry) in check.entries.iter().enumerate() {
            let Kind::Link(target) = &entry.kind else { continue };
            let Some(place) = self.places[index].clone() else { continue };
            make_parent(&place)?;
            match make_link(target, &place) {
                Ok(()) => self.done.links += 1,
                Err(e) if is_taken(&e) => self.leave_out(index, TAKEN),
                Err(_) if cfg!(windows) => {
                    self.leave_out(index, "it is a link, and Windows makes links only for administrators or in developer mode");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

const TAKEN: &str = "another entry has the same name on this computer";

fn is_taken(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::AlreadyExists | ErrorKind::NotADirectory | ErrorKind::IsADirectory)
}

fn make_parent(place: &Path) -> io::Result<()> {
    place.parent().map_or(Ok(()), fs::create_dir_all)
}

#[cfg(unix)]
fn make_link(target: &str, place: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, place)
}

#[cfg(windows)]
fn make_link(target: &str, place: &Path) -> io::Result<()> {
    let target = target.replace('/', "\\");
    if place.parent().is_some_and(|p| p.join(&target).is_dir()) {
        std::os::windows::fs::symlink_dir(target, place)
    } else {
        std::os::windows::fs::symlink_file(target, place)
    }
}

fn create(place: &Path, mode: Option<u32>) -> io::Result<File> {
    make_parent(place)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Never setuid, always readable for its owner. The system takes its umask off.
        options.mode(mode.map_or(0o666, |m| m & 0o777 | 0o600));
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(place)
}

impl Sink for Writer<'_> {
    fn start(&mut self, index: usize, entry: &Entry) -> io::Result<()> {
        self.now = None;
        self.now_size = 0;
        // The second reading must find what the first one checked.
        if self.check.entries.get(index).is_none_or(|e| e.name != entry.name || e.kind != entry.kind) {
            return Err(changed());
        }
        let Some(place) = self.places[index].clone() else { return Ok(()) };
        match create(&place, entry.mode) {
            Ok(file) => self.now = Some((file, place, index)),
            Err(e) if is_taken(&e) => self.leave_out(index, TAKEN),
            Err(e) if matches!(e.kind(), ErrorKind::InvalidFilename | ErrorKind::InvalidInput) => {
                self.leave_out(index, "this computer does not allow its name");
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", entry.name))),
        }
        Ok(())
    }

    fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some((file, _, index)) = &mut self.now else { return Ok(()) };
        self.now_size += bytes.len() as u64;
        if self.check.entries[*index].size.is_none_or(|size| self.now_size > size) {
            return Err(changed());
        }
        file.write_all(bytes)
    }

    fn end(&mut self) -> io::Result<()> {
        let Some((file, place, index)) = self.now.take() else { return Ok(()) };
        let time = self.check.entries[index].modified.and_then(|s| u64::try_from(s).ok());
        if let Some(time) = time.and_then(|s| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(s))) {
            // A date the file system cannot hold is no reason to stop.
            let _ = file.set_times(FileTimes::new().set_modified(time));
        }
        drop(file);
        if let Some(mark) = &self.origin {
            fs::write(origin_path(&place), mark)?;
        }
        self.done.files += 1;
        self.done.bytes += self.now_size;
        Ok(())
    }
}

fn changed() -> io::Error {
    io::Error::other("the archive changed while it was being unpacked")
}

/// Unpacks `archive` into `folder`, reading and checking it a second time on the way.
/// `check` is what the first reading found.
pub fn unpack(archive: &Path, check: &Check, limits: &Limits, folder: &Path) -> Result<Unpacked, Failed> {
    if !matches!(check.answer, Answer::NothingWrongFound | Answer::LookFirst) {
        return Err(Failed::early("not unpacked, because of the answer above"));
    }
    let shown = folder.display();
    match fs::read_dir(folder) {
        Ok(mut inside) => {
            if inside.next().is_some() {
                return Err(Failed::early(format!("{shown} is not empty; name a new or empty folder")));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(folder).map_err(|e| Failed::early(format!("cannot make {shown}: {e}")))?;
        }
        Err(e) => return Err(Failed::early(format!("{shown}: {e}"))),
    }
    let file = open(archive).map_err(|e| Failed::early(e.to_string()))?;
    let mut writer = Writer {
        root: folder,
        // Zips made on Windows may have backslashes; in a tar they are ordinary letters.
        how: if check.format == "zip" { Split::Both } else { Split::Slash },
        check,
        places: Vec::with_capacity(check.entries.len()),
        origin: origin(archive),
        now: None,
        now_size: 0,
        done: Unpacked::default(),
    };
    writer.plan();
    let result = check_reader(file, &inner_name(archive), limits, &mut writer)
        .and_then(|second| if second == *check { writer.finish() } else { Err(changed()) });
    if let Err(e) = result {
        let written = writer.done.files;
        // The file that was being written is half a file, and it is ours.
        if let Some((file, place, _)) = writer.now.take() {
            drop(file);
            let _ = fs::remove_file(place);
        }
        return Err(Failed { why: e.to_string(), written });
    }
    Ok(writer.done)
}
