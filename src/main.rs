use std::{
    env,
    ffi::{CString, OsStr},
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::{Path, PathBuf},
    process::ExitCode,
};

unsafe extern "C" {
    fn lwc_load(path: *const std::ffi::c_char, inspect: bool) -> std::ffi::c_int;
}

fn load(path: &Path, inspect: bool) -> io::Result<u8> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid path"))?;
    // C validates the PE headers before accessing the guest image.
    Ok(unsafe { lwc_load(path.as_ptr(), inspect) } as u8)
}

fn root() -> io::Result<PathBuf> {
    let base = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute()).map(|p| p.join(".local/share")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "set an absolute HOME or XDG_DATA_HOME"))?;
    Ok(base.join("lwc/apps"))
}

fn app_dir(name: &OsStr) -> io::Result<PathBuf> {
    let s = name.as_bytes();
    if s.is_empty() || s.len() > 64 || !s[0].is_ascii_alphanumeric() ||
        !s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "name must use ASCII letters, numbers, hyphens or underscores"));
    }
    Ok(root()?.join(name))
}

fn install(name: &OsStr, source: &Path) -> io::Result<u8> {
    let dir = app_dir(name)?;
    fs::create_dir_all(root()?)?;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let target = dir.join("program.exe");
    let result = (|| {
        let mut input = fs::File::open(source)?;
        let metadata = input.metadata()?;
        if !metadata.is_file() || metadata.len() > 256 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported file type or size"));
        }
        let mut output = OpenOptions::new().write(true).create_new(true).open(&target)?;
        let count = io::copy(&mut input, &mut output)?;
        if count != metadata.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "source changed during installation"));
        }
        output.flush()?;
        output.sync_all()?;
        drop(output);
        if load(&target, true)? != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PE validation failed"));
        }
        Ok(0)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
    }
    result?;
    println!("Installed {}", name.to_string_lossy());
    Ok(0)
}

fn uninstall(name: &OsStr) -> io::Result<u8> {
    let dir = app_dir(name)?;
    if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid application directory"));
    }
    // Remove only the single managed payload, never arbitrary application data.
    fs::remove_file(dir.join("program.exe"))?;
    fs::remove_dir(&dir)?;
    println!("Uninstalled {}", name.to_string_lossy());
    Ok(0)
}

fn execute(args: &[std::ffi::OsString]) -> io::Result<u8> {
    let command = args.first().and_then(|s| s.to_str()).unwrap_or("");
    match (command,args.len()) {
        ("--version",1) => { println!("lwc 0.1.0"); Ok(0) }
        ("inspect",2) => load(Path::new(&args[1]),true),
        ("run",2) => load(Path::new(&args[1]),false),
        ("install",3) => install(&args[1],Path::new(&args[2])),
        ("launch",2) => {
            let dir=app_dir(&args[1])?;
            if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid application directory"));
            }
            load(&dir.join("program.exe"),false)
        }
        ("uninstall",2) => uninstall(&args[1]),
        _ => {
            eprintln!("Usage: lwc inspect|run FILE.exe | install NAME FILE.exe | launch|uninstall NAME");
            Ok(2)
        }
    }
}

fn main() -> ExitCode {
    match execute(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(code) => ExitCode::from(code),
        Err(err) => { eprintln!("lwc: {err}"); ExitCode::from(125) }
    }
}
