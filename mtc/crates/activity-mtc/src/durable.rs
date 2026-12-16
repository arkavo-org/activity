//! Durable files: write a temp file, sync it, then rename.
//!
//! Same crash window as a tiled log: a reader sees either the old bytes or
//! the new bytes, never a torn tile. The caller syncs the parent directory.
//!
//! Secret state (`ticket.key`) is kept strictly outside the public tile
//! directory and opened/created with `0600` + `O_NOFOLLOW`.

use crate::error::MirrorError;
use crate::keys::{KeyError, read_private_bytes};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read as _, Write};
use std::path::{Component, Path, PathBuf};
use tlog_tiles::{PathElem, TlogTile};
use zeroize::Zeroizing;

pub(crate) fn create_dir_durably(dir: &Path) -> io::Result<()> {
    create_dir_durably_with_mode(dir, None)
}

fn create_private_dir_durably(dir: &Path) -> io::Result<()> {
    create_dir_durably_with_mode(dir, Some(0o700))
}

fn create_dir_durably_with_mode(dir: &Path, mode: Option<u32>) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let Some(parent) = dir.parent() else {
        return Err(ErrorKind::InvalidInput.into());
    };
    if parent.as_os_str().is_empty() {
        create_one_dir(dir, mode)?;
        return Ok(());
    }
    create_dir_durably_with_mode(parent, mode)?;
    let parent_file = File::open(parent)?;
    create_one_dir(dir, mode)?;
    parent_file.sync_all()
}

fn create_one_dir(dir: &Path, mode: Option<u32>) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::DirBuilderExt;
        return fs::DirBuilder::new().mode(m).create(dir);
    }
    let _ = mode;
    fs::create_dir(dir)
}

/// Acquires an exclusive non-blocking advisory lock on `dir/mirror.lock`.
///
/// The lock stays held for the lifetime of the returned [`File`]. Fails closed
/// with [`MirrorError::Locked`] if another mirror instance already owns `dir`,
/// refuses non-regular files at `mirror.lock`, and on Unix additionally enforces
/// `O_NOFOLLOW` (refusing symlinks) and `mode & 0o077 == 0`. `O_NONBLOCK` only keeps
/// the open from blocking; the regular-file check is what refuses a FIFO.
pub(crate) fn lock_mirror_dir(dir: &Path) -> Result<File, MirrorError> {
    let lock_path = dir.join("mirror.lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&lock_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(MirrorError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "mirror.lock must be a regular file",
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(MirrorError::Io(io::Error::new(
                ErrorKind::PermissionDenied,
                "mirror.lock must not be accessible to group or others",
            )));
        }
    }
    try_lock(&file)?;
    Ok(file)
}

#[cfg(not(test))]
fn try_lock(file: &File) -> Result<(), MirrorError> {
    file.try_lock().map_err(|err| match err {
        TryLockError::WouldBlock => MirrorError::Locked,
        TryLockError::Error(err) => MirrorError::Io(err),
    })
}

/// The unit-test build waits a moment before reporting [`MirrorError::Locked`].
///
/// Tests run as threads of one process, and some start child processes. Until a
/// child reaches `exec` it holds a copy of every open descriptor, so a lock that
/// one test just dropped can look held to its next open. A lock that really has
/// another owner is still refused, a quarter of a second later.
#[cfg(test)]
fn try_lock(file: &File) -> Result<(), MirrorError> {
    let give_up = std::time::Instant::now() + std::time::Duration::from_millis(250);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(err)) => return Err(MirrorError::Io(err)),
            Err(TryLockError::WouldBlock) if std::time::Instant::now() < give_up => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(TryLockError::WouldBlock) => return Err(MirrorError::Locked),
        }
    }
}

/// Writes `data` to `path` so a crash leaves the previous file or the new one.
pub(crate) fn write_durably(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = File::create(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

pub(crate) fn read_if_present(path: &Path) -> Result<Option<Vec<u8>>, MirrorError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Reads a regular non-symlink file with a hard byte cap (`O_NOFOLLOW | O_NONBLOCK` on Unix).
pub(crate) fn read_regular_nofollow(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "file exceeds maximum allowed size",
        ));
    }
    Ok(out)
}

pub(crate) fn encode_bundle<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, MirrorError> {
    let mut out = Vec::new();
    for entry in entries {
        let len = u16::try_from(entry.len()).map_err(|_| MirrorError::EntryTooLarge)?;
        out.extend(len.to_be_bytes());
        out.extend(entry);
    }
    Ok(out)
}

pub(crate) fn decode_bundle_prefix(data: &[u8], width: u32) -> Result<Vec<Vec<u8>>, MirrorError> {
    let mut rest = data;
    let mut entries = Vec::with_capacity(usize::try_from(width).unwrap_or(0));
    for _ in 0..width {
        let (len_bytes, tail) = rest
            .split_first_chunk::<2>()
            .ok_or(MirrorError::Corrupt("entry bundle"))?;
        let len = usize::from(u16::from_be_bytes(*len_bytes));
        let (entry, tail) = tail
            .split_at_checked(len)
            .ok_or(MirrorError::Corrupt("entry bundle"))?;
        entries.push(entry.to_vec());
        rest = tail;
    }
    Ok(entries)
}

pub(crate) fn bundle_path(index: u64, width: u32) -> String {
    TlogTile::new(0, index, width, Some(PathElem::Entries)).path()
}

fn read_bundle_file(dir: &Path, index: u64, width: u32) -> Result<Vec<u8>, MirrorError> {
    let partial = dir.join(bundle_path(index, width));
    match fs::read(&partial) {
        Ok(data) => Ok(data),
        Err(error) if error.kind() == ErrorKind::NotFound && width < TlogTile::FULL_WIDTH => Ok(
            fs::read(dir.join(bundle_path(index, TlogTile::FULL_WIDTH)))?,
        ),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn load_entries(dir: &Path, count: u64) -> Result<Vec<Vec<u8>>, MirrorError> {
    let mut entries = Vec::new();
    while u64_len(entries.len())? < count {
        let have = u64_len(entries.len())?;
        let full = u64::from(TlogTile::FULL_WIDTH);
        let index = have / full;
        let width = u32::try_from((count - have).min(full))
            .map_err(|_| MirrorError::Corrupt("entry bundle width"))?;
        let data = read_bundle_file(dir, index, width)?;
        entries.extend(decode_bundle_prefix(&data, width)?);
    }
    Ok(entries)
}

pub(crate) fn read_frontier(dir: &Path) -> Result<u64, MirrorError> {
    match fs::read_to_string(dir.join("next-entry")) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
        Ok(text) => parse_frontier(&text),
    }
}

pub(crate) fn write_frontier(dir: &Path, count: u64) -> Result<(), MirrorError> {
    write_durably(&dir.join("next-entry"), format!("{count}\n").as_bytes())?;
    Ok(())
}

fn parse_frontier(text: &str) -> Result<u64, MirrorError> {
    let text = text.trim_end_matches(['\n', '\r']);
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(MirrorError::Corrupt("next-entry"));
    }
    text.parse().map_err(|_| MirrorError::Corrupt("next-entry"))
}

/// Ensures `private_path` lies strictly outside `public_dir` (checking both
/// canonicalized ancestor paths and lexically normalized absolute paths).
///
/// # Errors
/// Returns [`MirrorError::PrivateFileInPublicDir`] if `private_path` resolves
/// to or inside `public_dir`.
pub fn ensure_path_outside_dir(public_dir: &Path, private_path: &Path) -> Result<(), MirrorError> {
    if is_path_inside_dir(public_dir, private_path)? {
        return Err(MirrorError::PrivateFileInPublicDir(
            private_path.display().to_string(),
        ));
    }
    Ok(())
}

/// Validates that an existing private state directory is a real non-symlink
/// directory inaccessible to group or others (`mode & 0o077 == 0`).
///
/// If `dir` does not yet exist, returns `Ok(())` (creation sets mode `0700`).
///
/// # Errors
/// Fails closed if `dir` is a symlink, not a directory, or accessible to group/others.
pub fn check_private_dir_permissions(dir: &Path) -> Result<(), MirrorError> {
    match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(MirrorError::Key(KeyError::Permissions(
                    dir.display().to_string(),
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(MirrorError::Key(KeyError::Permissions(
                        dir.display().to_string(),
                    )));
                }
            }
            Ok(())
        }
    }
}

fn is_path_inside_dir(public_dir: &Path, candidate: &Path) -> Result<bool, MirrorError> {
    let canon_public = resolve_path_preserving_tail(public_dir)?;
    let canon_candidate = resolve_path_preserving_tail(candidate)?;
    if canon_candidate == canon_public || canon_candidate.starts_with(&canon_public) {
        return Ok(true);
    }
    // Also check lexical absolute paths in case symlinks change later.
    let abs_public = normalize_lexical(&std::path::absolute(public_dir)?);
    let abs_candidate = normalize_lexical(&std::path::absolute(candidate)?);
    Ok(abs_candidate == abs_public || abs_candidate.starts_with(&abs_public))
}

/// Ensures `ticket_key_path` is strictly outside `public_dir` (even through
/// relative `..` segments or symlinks) and refuses startup if a legacy
/// `ticket.key` still exists inside `public_dir`.
pub(crate) fn validate_ticket_key_path_outside_dir(
    public_dir: &Path,
    ticket_key_path: &Path,
) -> Result<(), MirrorError> {
    match fs::symlink_metadata(public_dir.join("ticket.key")) {
        Ok(_) => return Err(MirrorError::LegacyTicketKeyInPublicDir),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if ticket_key_path.file_name().is_none() || ticket_key_path.parent().is_none() {
        return Err(MirrorError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "ticket key path must include a file name and parent directory",
        )));
    }
    if is_path_inside_dir(public_dir, ticket_key_path)? {
        return Err(MirrorError::TicketKeyInPublicDir);
    }
    Ok(())
}

/// Loads or durably creates the 32-byte `ticket.key` at `ticket_key_path`,
/// strictly outside `public_dir`, enforcing mode `0600` and `O_NOFOLLOW` on
/// the key file and `mode & 0o077 == 0` on any existing parent directory.
pub(crate) fn load_or_create_ticket_key_at(
    public_dir: &Path,
    ticket_key_path: &Path,
) -> Result<Zeroizing<[u8; 32]>, MirrorError> {
    let abs_ticket_key = absolutize_path(ticket_key_path)?;
    validate_ticket_key_path_outside_dir(public_dir, &abs_ticket_key)?;
    let parent = abs_ticket_key.parent().ok_or_else(|| {
        MirrorError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "ticket key path has no parent directory",
        ))
    })?;
    check_private_dir_permissions(parent)?;
    match read_private_bytes(&abs_ticket_key, 32) {
        Ok(bytes) => parse_ticket_key_bytes(&bytes),
        Err(KeyError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            create_ticket_key_at(public_dir, &abs_ticket_key)
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn absolutize_path(path: &Path) -> io::Result<PathBuf> {
    Ok(normalize_lexical(&std::path::absolute(path)?))
}

fn parse_ticket_key_bytes(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, MirrorError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MirrorError::Corrupt("ticket key"))?;
    Ok(Zeroizing::new(arr))
}

fn create_ticket_key_at(
    public_dir: &Path,
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, MirrorError> {
    let parent = path.parent().ok_or_else(|| {
        MirrorError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "ticket key path has no parent directory",
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        create_private_dir_durably(parent)?;
    }
    // Re-check after creating parent so symlinks cannot redirect into public_dir.
    validate_ticket_key_path_outside_dir(public_dir, path)?;

    let mut key = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut *key).map_err(|_| MirrorError::Random)?;

    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| MirrorError::Random)?;
    let tmp_name = format!(
        ".ticket.key.tmp.{}.{}",
        std::process::id(),
        hex::encode(nonce)
    );
    let tmp_path = parent.join(tmp_name);

    let mut file = create_private_nofollow(&tmp_path)?;
    if let Err(err) = file.write_all(&*key).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(file);

    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            File::open(parent)?.sync_all()?;
            Ok(key)
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            let existing = read_private_bytes(path, 32)?;
            parse_ticket_key_bytes(&existing)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err.into())
        }
    }
}

fn create_private_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Canonicalizes the deepest existing ancestor of `path` and re-appends the
/// remaining normalized tail components.
fn resolve_path_preserving_tail(path: &Path) -> io::Result<PathBuf> {
    let abs = normalize_lexical(&std::path::absolute(path)?);
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = if existing.exists() {
        fs::canonicalize(existing)?
    } else {
        existing.to_path_buf()
    };
    for component in tail.into_iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn u64_len(len: usize) -> Result<u64, MirrorError> {
    u64::try_from(len).map_err(|_| MirrorError::Corrupt("entry count overflows u64"))
}
