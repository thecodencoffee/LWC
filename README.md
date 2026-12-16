# LWC

Linux Windows Compatibility is an original, on-demand Linux runtime for Windows executables. Built with Rust, C and x86-64 assembly. No Wine, Proton or virtualization.

**Status:** Experimental 0.1.0. Supports a small subset of AMD64 PE32+ console executables, image relocation, selected Win32 imports and portable executable installation. Windows installers, DLL loading, GUI, DirectX, games and full Win32 compatibility are pending.

## Build and test

Requires x86-64 Linux, Rust 1.85+, GCC, GNU binutils and Make.

```sh
make
make test
make install PREFIX="$HOME/.local"
```

## Usage

```sh
lwc inspect program.exe
lwc run program.exe
lwc install example program.exe
lwc launch example
lwc uninstall example
```

Only run trusted executables. Guest code runs with your Linux user permissions. Guest execution uses a separate child process for crash containment; this is not a security sandbox. LWC does not yet provide filesystem or network isolation. Portable installation copies a PE file and does not execute Windows setup programs or resolve their dependencies.

MIT licensed.
