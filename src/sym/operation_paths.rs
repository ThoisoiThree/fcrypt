//! Preflight the read and write paths of an entire invocation before prompting.
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{AppError, Result};

#[derive(Clone, Copy)]
enum Role {
    Input,
    Output,
    Credential(&'static str),
}

#[derive(Default)]
pub struct OperationPaths {
    names: HashMap<PathBuf, Role>,
    #[cfg(unix)]
    inodes: HashMap<(u64, u64), Role>,
}

impl OperationPaths {
    pub fn files(&mut self, input: &Path, output: &Path) -> Result<()> {
        self.add(input, Role::Input)?;
        self.output(output)
    }

    pub fn output(&mut self, path: &Path) -> Result<()> {
        self.add(path, Role::Output)
    }

    pub fn credential(&mut self, path: Option<&Path>, kind: &'static str) -> Result<()> {
        if let Some(path) = path {
            self.add(path, Role::Credential(kind))?;
        }
        Ok(())
    }

    fn add(&mut self, path: &Path, role: Role) -> Result<()> {
        let name = resolved_name(path)?;
        if let Some(previous) = self.names.insert(name, role) {
            check_roles(previous, role, path)?;
        }
        #[cfg(unix)]
        if let Ok(metadata) = fs::metadata(path) {
            use std::os::unix::fs::MetadataExt;
            if let Some(previous) = self.inodes.insert((metadata.dev(), metadata.ino()), role) {
                check_roles(previous, role, path)?;
            }
        }
        Ok(())
    }
}

// Resolve existing parents as well as existing files. Outputs and new identity
// directories often do not exist at the time of preflight.
pub(crate) fn resolved_name(path: &Path) -> Result<PathBuf> {
    let absolute = std::env::current_dir()?.join(path);
    for ancestor in absolute.ancestors() {
        match fs::canonicalize(ancestor) {
            Ok(mut name) => {
                for component in absolute
                    .strip_prefix(ancestor)
                    .expect("ancestor is a prefix")
                    .components()
                {
                    match component {
                        std::path::Component::ParentDir => {
                            name.pop();
                        }
                        other => name.push(other.as_os_str()),
                    }
                }
                return Ok(name);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(absolute)
}

fn check_roles(first: Role, second: Role, path: &Path) -> Result<()> {
    use Role::*;
    let message = match (first, second) {
        (Credential(_), Credential(_)) => return Ok(()),
        (Credential(kind), Output) | (Output, Credential(kind)) => {
            format!("{kind} must not be the output file")
        }
        (Credential(kind), Input) | (Input, Credential(kind)) => {
            format!("{kind} must not be the input file")
        }
        (Input, Input) => format!("input file listed more than once: {}", path.display()),
        (Output, Output) => format!(
            "more than one output would be written to {}",
            path.display()
        ),
        (Input, Output) | (Output, Input) => {
            format!("output {} is also an input file", path.display())
        }
    };
    Err(AppError::InvalidArgument(message))
}
