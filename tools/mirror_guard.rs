//! AttoXP exact Git tree and blob verification for temporary private CI mirrors.
//! Dependency-free Rust. Linux-only: fail closed without descriptor-relative
//! no-symlink openat support. Verification is SOURCE_ONLY, not runner trust,
//! independent approval, compiled guest proof, or release authentication.
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const MAX_FILE: u64 = 32 * 1024 * 1024;

// Linux O_DIRECTORY, O_NOFOLLOW and O_CLOEXEC. Non-Linux targets are
// intentionally unsupported rather than silently following symlinks.
#[cfg(not(target_os = "linux"))]
compile_error!("mirror_guard requires Linux openat no-follow semantics");

unsafe extern "C" {
    fn openat(dirfd: i32, pathname: *const std::os::raw::c_char, flags: i32) -> i32;
}

const O_DIRECTORY: i32 = 0o200000;
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    path: String,
    mode: String,
    oid: String,
}

fn safe_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.as_bytes().contains(&0)
        || path.split('/').any(|p| p.is_empty() || matches!(p, "." | ".." | ".git"))
    {
        return Err(format!("unsafe Git path: {path:?}"));
    }
    Ok(())
}

fn cmd_output(root: &Path, prog: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(prog);
    cmd.current_dir(root).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| format!("{prog} spawn error: {e}"))?;
    if let Some(bytes) = stdin {
        child.stdin.take().ok_or("missing child stdin")?
            .write_all(bytes).map_err(|e| format!("{prog} stdin: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("{prog} wait: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{prog} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    cmd_output(root, "git", args, None)
}

fn root_dir() -> Result<PathBuf, String> {
    let raw = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    let path = String::from_utf8(raw).map_err(|_| "invalid Git root encoding")?;
    fs::canonicalize(path.trim()).map_err(|e| format!("invalid Git root: {e}"))
}

fn sha256_of(root: &Path, bytes: &[u8]) -> Result<String, String> {
    let output = cmd_output(root, "sha256sum", &["-b"], Some(bytes))?;
    let digest = String::from_utf8(output).map_err(|_| "invalid sha256sum output")?;
    let value = digest.split_whitespace().next().ok_or("missing SHA256")?;
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("invalid SHA256 output".into());
    }
    Ok(value.to_owned())
}

fn git_format(root: &Path) -> Result<usize, String> {
    let raw = git(root, &["rev-parse", "--show-object-format"])?;
    match String::from_utf8_lossy(&raw).trim() {
        "sha1" => Ok(40),
        "sha256" => Ok(64),
        _ => Err("unsupported Git object format".into()),
    }
}

fn parse_manifest(data: &[u8], oid_len: usize) -> Result<Vec<Entry>, String> {
    if data.is_empty() || data.len() > MAX_MANIFEST || data.last() != Some(&0) {
        return Err("empty, oversized or unterminated Git tree manifest".into());
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for record in data.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let tab = record.iter().position(|&b| b == b'\t').ok_or("Git record missing tab")?;
        let header = std::str::from_utf8(&record[..tab]).map_err(|_| "invalid record header")?;
        let name = std::str::from_utf8(&record[tab + 1..]).map_err(|_| "invalid Git path UTF8")?;
        safe_path(name)?;
        let parts = header.split_whitespace().collect::<Vec<_>>();
        if parts.len() != 3 || !matches!(parts[0], "100644" | "100755") || parts[1] != "blob" {
            return Err(format!("symlink/submodule/unsupported Git tree entry: {name}"));
        }
        if parts[2].len() != oid_len
            || !parts[2].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!("invalid Git object ID for {name}"));
        }
        if !seen.insert(name) {
            return Err(format!("duplicate Git tree path: {name}"));
        }
        entries.push(Entry {
            path: name.to_owned(),
            mode: parts[0].to_owned(),
            oid: parts[2].to_owned(),
        });
    }
    if entries.is_empty() {
        return Err("no regular tracked source blobs".into());
    }
    Ok(entries)
}

fn original_tree(root: &Path) -> Result<Vec<u8>, String> {
    git(root, &["ls-tree", "-rz", "HEAD"])
}

fn open_component(parent: &File, name: &str, directory: bool) -> Result<File, String> {
    let name = CString::new(name).map_err(|_| "NUL component")?;
    let mut flags = O_NOFOLLOW | O_CLOEXEC;
    if directory {
        flags |= O_DIRECTORY;
    }
    let fd = unsafe { openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(format!("openat refused component: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: the successful openat call returns a newly owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn nofollow_file(root: &Path, rel: &str) -> Result<File, String> {
    safe_path(rel)?;
    let base = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        .open(root)
        .map_err(|e| format!("cannot safely open repository root: {e}"))?;
    let mut dir = base;
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            dir = open_component(&dir, part, true)?;
        } else {
            let file = open_component(&dir, part, false)?;
            if !file.metadata().map_err(|e| e.to_string())?.is_file() {
                return Err(format!("{rel}: not a regular source file"));
            }
            return Ok(file);
        }
    }
    Err("empty source relative path".into())
}

fn disk_oid(root: &Path, entry: &Entry) -> Result<String, String> {
    let mut file = nofollow_file(root, &entry.path)?;
    let before = file.metadata().map_err(|e| e.to_string())?;
    if before.len() > MAX_FILE {
        return Err(format!("{}: source file exceeds 32 MiB guard limit", entry.path));
    }
    let exec = before.mode() & 0o111 != 0;
    if exec != (entry.mode == "100755") {
        return Err(format!("{}: working-tree executable mode differs", entry.path));
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|e| e.to_string())?;
    let after = file.metadata().map_err(|e| e.to_string())?;
    if data.len() as u64 != before.len()
        || before.len() != after.len()
        || before.ino() != after.ino()
        || before.dev() != after.dev()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(format!("{}: modified during read", entry.path));
    }
    let hash = cmd_output(root, "git", &["hash-object", "--stdin", "--no-filters"], Some(&data))?;
    let oid = String::from_utf8(hash).map_err(|_| "invalid git hash-object output")?;
    Ok(oid.trim().to_owned())
}

fn verify(root: &Path, raw: &[u8], expected_sha256: &str) -> Result<usize, String> {
    if expected_sha256.len() != 64
        || !expected_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("trusted manifest SHA256 must be 64 lowercase hex chars".into());
    }
    if sha256_of(root, raw)? != expected_sha256 {
        return Err("out-of-band manifest SHA256 mismatch".into());
    }
    let current = original_tree(root)?;
    // Exact byte equality binds every tracked file path, mode and Git blob OID.
    // Subset manifests are intentionally unsupported.
    if raw != current {
        return Err("manifest differs from complete original Git HEAD tree".into());
    }
    let entries = parse_manifest(raw, git_format(root)?)?;
    let status = git(root, &["status", "--porcelain=v1", "--untracked-files=all"])?;
    if !status.is_empty() {
        return Err("working tree/index has mutations or untracked files".into());
    }
    for entry in &entries {
        if disk_oid(root, entry)? != entry.oid {
            return Err(format!("working tree source blob mismatch: {}", entry.path));
        }
    }
    Ok(entries.len())
}

fn export(root: &Path) -> Result<Vec<u8>, String> {
    let raw = original_tree(root)?;
    parse_manifest(&raw, git_format(root)?)?;
    Ok(raw)
}

fn usage() -> &'static str {
    "usage: mirror_guard export > /tmp/manifest.bin | mirror_guard verify /tmp/manifest.bin --expected-sha256 64_HEX | mirror_guard self-test"
}

fn cli() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd] if cmd == "export" => {
            let bytes = export(&root_dir()?)?;
            std::io::stdout().write_all(&bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        [cmd, file, opt, sha] if cmd == "verify" && opt == "--expected-sha256" => {
            let data = fs::read(file).map_err(|e| format!("cannot read manifest: {e}"))?;
            let count = verify(&root_dir()?, &data, sha)?;
            println!("ATTOXP_EXACT_BLOB_MIRROR_PASS tracked_files={count} scope=SOURCE_ONLY");
            Ok(())
        }
        [cmd] if cmd == "self-test" => self_test(),
        _ => Err(usage().into()),
    }
}

fn self_test() -> Result<(), String> {
    let fixture = TestRepo::new()?;
    let raw = export(&fixture.root)?;
    let sha = sha256_of(&fixture.root, &raw)?;
    if verify(&fixture.root, &raw, &sha)? != 2 {
        return Err("positive self-test failed".into());
    }
    fs::write(fixture.root.join("src/a.txt"), b"tampered\n").map_err(|e| e.to_string())?;
    if verify(&fixture.root, &raw, &sha).is_ok() {
        return Err("mutation control unexpectedly passed".into());
    }
    println!("ATTOXP_MIRROR_GUARD_RUST_SELF_TEST_PASS");
    Ok(())
}

fn main() -> ExitCode {
    match cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ATTOXP_MIRROR_GUARD_DENY {error}");
            ExitCode::FAILURE
        }
    }
}

// Used by Rust self-test and regression tests; no Python or third-party deps.
struct TestRepo {
    root: PathBuf,
}
impl TestRepo {
    fn new() -> Result<Self, String> {
        let id = format!("attoxp-rust-mirror-{}-{}", std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?.as_nanos());
        let root = std::env::temp_dir().join(id);
        fs::create_dir(&root).map_err(|e| e.to_string())?;
        let repo = Self { root };
        git(&repo.root, &["init", "-q"])?;
        git(&repo.root, &["config", "user.name", "AttoXP Rust Security Test"])?;
        git(&repo.root, &["config", "user.email", "rust-test@example.invalid"])?;
        fs::create_dir(repo.root.join("src")).map_err(|e| e.to_string())?;
        fs::write(repo.root.join("src/a.txt"), b"hello\n").map_err(|e| e.to_string())?;
        fs::write(repo.root.join("b.txt"), b"goodbye\n").map_err(|e| e.to_string())?;
        git(&repo.root, &["add", "."])?;
        git(&repo.root, &["commit", "-qm", "fixture"])?;
        Ok(repo)
    }
}
impl Drop for TestRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn fixture() -> (TestRepo, Vec<u8>, String) {
        let f = TestRepo::new().unwrap();
        let manifest = export(&f.root).unwrap();
        let sha = sha256_of(&f.root, &manifest).unwrap();
        (f, manifest, sha)
    }

    #[test]
    fn exports_full_git_tree_and_verifies_exact_blob_bytes() {
        let (f, manifest, sha) = fixture();
        assert_eq!(verify(&f.root, &manifest, &sha).unwrap(), 2);
    }

    #[test]
    fn refuses_mutated_bytes_and_untracked_files() {
        let (f, manifest, sha) = fixture();
        fs::write(f.root.join("src/a.txt"), b"evil\n").unwrap();
        assert!(verify(&f.root, &manifest, &sha).is_err());
        fs::write(f.root.join("src/a.txt"), b"hello\n").unwrap();
        fs::write(f.root.join("rogue.txt"), b"x").unwrap();
        assert!(verify(&f.root, &manifest, &sha).is_err());
    }

    #[test]
    fn denies_manifest_sha_tampering_even_if_valid_tree() {
        let (f, manifest, _) = fixture();
        assert!(verify(&f.root, &manifest, &"0".repeat(64)).is_err());
        assert!(verify(&f.root, &manifest, "bad-digest").is_err());
        let mut extra = manifest.clone();
        extra.extend_from_slice(&manifest);
        let digest = sha256_of(&f.root, &extra).unwrap();
        assert!(verify(&f.root, &extra, &digest).is_err());
    }

    #[test]
    fn denies_symlink_leaf_and_symlink_directory() {
        let (f, _, _) = fixture();
        let leaf = f.root.join("src/a.txt");
        fs::remove_file(&leaf).unwrap();
        symlink(f.root.join("b.txt"), &leaf).unwrap();
        assert!(nofollow_file(&f.root, "src/a.txt").is_err());
        fs::remove_file(&leaf).unwrap();
        fs::rename(f.root.join("src"), f.root.join("old-src")).unwrap();
        symlink(f.root.join("old-src"), f.root.join("src")).unwrap();
        assert!(nofollow_file(&f.root, "src/a.txt").is_err());
    }

    #[test]
    fn rejects_symlinks_in_committed_git_tree() {
        let (f, _, _) = fixture();
        symlink("src/a.txt", f.root.join("tracked-link")).unwrap();
        git(&f.root, &["add", "tracked-link"]).unwrap();
        git(&f.root, &["commit", "-qm", "add symlink"]).unwrap();
        assert!(export(&f.root).is_err());
    }

    #[test]
    fn rejects_mode_drift_from_tracked_blob_mode() {
        let (f, manifest, sha) = fixture();
        fs::set_permissions(f.root.join("b.txt"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify(&f.root, &manifest, &sha).is_err());
    }

    #[test]
    fn path_safety_prevents_traversal_and_backslashes() {
        for path in ["", "../a", "/etc/passwd", "src//a", "src/../a",
            "./src/a", "src/./a", "src\\a", ".git/config"] {
            assert!(safe_path(path).is_err(), "accepted {path}");
        }
        assert!(safe_path("src/valid.atto").is_ok());
    }

    #[test]
    fn structural_manifest_parser_refuses_fake_git_records() {
        let bogus = [
            b"120000 blob 0123456789012345678901234567890123456789\tlink\0".as_slice(),
            b"100644 commit 0123456789012345678901234567890123456789\tmod\0".as_slice(),
            b"100644 blob 0123456789012345678901234567890123456789\t../escape\0".as_slice(),
            b"100644 blob 0123456789012345678901234567890123456789\tfile".as_slice(),
        ];
        for item in bogus {
            assert!(parse_manifest(item, 40).is_err());
        }
    }

    #[test]
    fn fails_closed_without_full_manifest() {
        let (f, manifest, _) = fixture();
        let first = manifest.split(|&b| b == 0).next().unwrap();
        let mut subset = first.to_vec();
        subset.push(0);
        let digest = sha256_of(&f.root, &subset).unwrap();
        assert!(verify(&f.root, &subset, &digest).is_err());
    }

    #[test]
    fn self_test_has_actual_mutation_witness() {
        self_test().unwrap();
    }
}
