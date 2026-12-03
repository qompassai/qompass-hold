use std::{
    collections::HashMap,
    env,
    ffi::OsStr,
    fs::{FileType, Metadata},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    fs::{
        DirBuilder, File, OpenOptions, metadata, read, read_dir, read_to_string, remove_dir_all,
        remove_file,
    },
    io::AsyncWriteExt,
    process::Command,
};

use crate::error::{Error, Result};

#[derive(Debug)]
pub struct PasswordStore {
    pub directory: PathBuf,
    gpg_opts: Option<String>,
    file_mode: u32,
    dir_mode: u32,
}

impl PasswordStore {
    /// Build a store rooted at `directory` without consulting the
    /// environment or a `.gpg-id` file. Test-only: production code
    /// goes through `from_env`.
    #[cfg(test)]
    pub(crate) fn for_test(directory: PathBuf) -> Self {
        Self {
            directory,
            gpg_opts: None,
            file_mode: 0o600,
            dir_mode: 0o700,
        }
    }

    /// Initialize this PasswordStore instance from env vars
    pub fn from_env() -> Result<Self> {
        let mut env: HashMap<String, String> = env::vars().collect();

        // Either ~/.password-store or $PASSWORD_STORE_DIR
        let directory = env
            .get("PASSWORD_STORE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = Path::new(env.get("HOME").expect("$HOME must be set"));
                home.join(".password-store")
            });

        let gpg_opts = env.remove("PASSWORD_STORE_GPG_OPTS");

        let umask = env
            .get("PASSWORD_STORE_UMASK")
            .and_then(|s| u32::from_str_radix(s, 8).ok())
            .unwrap_or(0o077);

        // lower 3 octal digits
        let dir_mode = !umask & 0o777;
        // lower 3 digits without execute bit
        let file_mode = !(umask | 0o111) & 0o777;

        Ok(Self {
            directory,
            gpg_opts,
            dir_mode,
            file_mode,
        })
    }

    fn get_full_secret_path(&self, path: impl AsRef<Path>) -> PathBuf {
        let mut path = self.directory.join(path);

        // add .gpg to the end if necessary
        if path.extension() != Some(OsStr::new("gpg")) {
            let os_str = path.as_mut_os_string();
            os_str.push(".gpg");
        };

        path
    }

    fn make_gpg_process(&self) -> Command {
        let mut command = Command::new("gpg");

        // apply the gpg opts
        if let Some(opts) = &self.gpg_opts {
            command.args(opts.split_ascii_whitespace());
        }

        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        command
    }

    /// Read a single password at the given path
    pub async fn read_password(&self, path: impl AsRef<Path>, can_prompt: bool) -> Result<Vec<u8>> {
        let contents = read(self.get_full_secret_path(path)).await?;

        let mut command = self.make_gpg_process();

        if !can_prompt {
            // don't activate pinentry if we can't prompt
            command.arg("--pinentry-mode=error");
        }

        command.arg("--decrypt").arg("-");

        let mut process = command.spawn()?;

        let mut stdin = process.stdin.take().expect("child has stdin");

        tokio::task::spawn(async move { stdin.write_all(&contents).await });

        let output = process.wait_with_output().await?;
        if output.status.success() {
            // gpg decrypted successfully
            Ok(output.stdout)
        } else {
            Err(Error::Gpg(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ))
        }
    }

    async fn get_gpg_id(&self, dir: impl AsRef<Path>) -> Result<String> {
        for component in dir.as_ref().ancestors() {
            let gpg_id_path = component.join(".gpg-id");
            match read_to_string(gpg_id_path).await {
                Ok(value) => return Ok(value.trim().into()),
                // not found, continue
                Err(ref e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => Err(e)?,
            }

            // at the root pass dir
            if component == self.directory {
                break;
            }
        }
        // we couldn't find a gpg key
        Err(Error::NotInitialized)
    }

    async fn ensure_dirs(&self, dir: impl AsRef<Path>) -> Result {
        // create this dir
        Ok(DirBuilder::new()
            .recursive(true)
            .mode(self.dir_mode)
            .create(dir)
            .await?)
    }

    /// write a single password
    pub async fn write_password(&self, path: impl AsRef<Path>, value: Vec<u8>) -> Result {
        let full_path = self.get_full_secret_path(path);

        let dir = full_path.parent().expect("path is a file");

        self.ensure_dirs(dir).await?;

        let gpg_id = self.get_gpg_id(dir).await?;

        let mut process = self
            .make_gpg_process()
            .arg("--recipient")
            .arg(gpg_id)
            .arg("--encrypt")
            .arg("-")
            .spawn()?;

        let mut stdin = process.stdin.take().expect("child has stdin");

        tokio::task::spawn(async move { stdin.write_all(&value).await });

        let output = process.wait_with_output().await?;
        if output.status.success() {
            // encryption successful

            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(self.file_mode)
                .open(full_path)
                .await?;

            file.write_all(&output.stdout).await?;

            Ok(())
        } else {
            Err(Error::Gpg(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ))
        }
    }

    pub async fn delete_password(&self, path: impl AsRef<Path>) -> Result {
        let full_path = self.get_full_secret_path(path);
        match remove_file(full_path).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /****** Some useful FS utilities ******/

    /// list the file and directories inside a parent directory
    pub async fn list_items(&self, dir: impl AsRef<Path>) -> Result<Vec<(FileType, String)>> {
        let dir = self.directory.join(dir);
        self.ensure_dirs(&dir).await?;

        let mut dir_items = read_dir(dir).await?;

        let mut items = vec![];

        while let Some(item) = dir_items.next_entry().await? {
            let file_type = item.file_type().await?;
            let name = item.file_name().to_string_lossy().into_owned();
            items.push((file_type, name));
        }

        Ok(items)
    }

    /// open a file for writing
    pub async fn open_file(&self, file_path: impl AsRef<Path>) -> Result<File> {
        let path = self.directory.join(file_path);
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(OpenOptions::new()
            .write(true)
            .create(true)
            // read/write working handle: existing content is the
            // stored entry and must survive the open.
            .truncate(false)
            .read(true)
            .mode(self.file_mode)
            .open(path)
            .await?)
    }

    /// get metadata on a file
    pub async fn stat_file(&self, file_path: impl AsRef<Path>) -> Result<Metadata> {
        let path = self.directory.join(file_path);
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(metadata(path).await?)
    }

    /// make a dir and all its parents
    pub async fn make_dir(&self, dir: impl AsRef<Path>) -> Result {
        self.ensure_dirs(self.directory.join(dir)).await
    }

    /// recursively remove a dir
    pub async fn remove_dir(&self, dir: impl AsRef<Path>) -> Result {
        Ok(remove_dir_all(self.directory.join(dir)).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qompass-hold-pass-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp store dir");
        dir
    }

    // Validation: secret paths join onto the store root and gain
    // exactly one `.gpg` suffix.
    #[test]
    fn full_secret_path_joins_root_and_adds_gpg_suffix() {
        let store = PasswordStore::for_test(PathBuf::from("/tmp/qh-store"));
        assert_eq!(
            store.get_full_secret_path("login/example"),
            PathBuf::from("/tmp/qh-store/login/example.gpg")
        );
        assert_eq!(
            store.get_full_secret_path("login/example.gpg"),
            PathBuf::from("/tmp/qh-store/login/example.gpg")
        );
    }

    // Validation: the `.gpg-id` at the store root is found from a
    // nested secret directory, and its contents are trimmed.
    #[tokio::test]
    async fn gpg_id_found_from_nested_dir() {
        let dir = unique_temp_dir("gpg-id");
        fs::write(dir.join(".gpg-id"), "  TESTKEY123\n").unwrap();
        let store = PasswordStore::for_test(dir.clone());
        let id = store
            .get_gpg_id(dir.join("nested/deeper"))
            .await
            .expect("gpg id at store root");
        assert_eq!(id, "TESTKEY123");
        let _ = fs::remove_dir_all(&dir);
    }

    // Adversarial: with no `.gpg-id` in the store, lookup fails with
    // NotInitialized -- and a `.gpg-id` OUTSIDE the store root (in a
    // parent directory) must not be picked up: the ancestor walk
    // stops at the store boundary.
    #[tokio::test]
    async fn gpg_id_missing_or_outside_store_is_not_initialized() {
        let base = unique_temp_dir("gpg-id-outside");
        let store_dir = base.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        fs::write(base.join(".gpg-id"), "OUTSIDEKEY").unwrap();
        let store = PasswordStore::for_test(store_dir.clone());
        let err = store
            .get_gpg_id(store_dir.join("nested"))
            .await
            .expect_err("no gpg id inside the store");
        assert!(matches!(err, Error::NotInitialized), "got {err:?}");
        let _ = fs::remove_dir_all(&base);
    }
}
