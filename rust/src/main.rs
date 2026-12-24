use std::io::IsTerminal;

fn main() {
    // An argument that is not valid Unicode (a shell glob can name any file) is a usage error.
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let (args, result) = match args {
        Ok(args) => {
            let result = vorda::cli::run(&args);
            (args, result)
        }
        Err(argument) => {
            let message = format!("{argument:?} is not valid Unicode; name its folder instead");
            (Vec::new(), Err(vorda::Error::usage(message)))
        }
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            // People at a terminal get plain text; scripts, agents, CI logs and anyone who asked
            // for machine output (`--json`) keep the JSON line.
            let report =
                if std::io::stderr().is_terminal() && !vorda::error::wants_machine_output(&args) {
                    vorda::error::person_report(&error, &args, color())
                } else {
                    vorda::error::machine_report(&error, &args)
                };
            eprintln!("{report}");
            std::process::exit(if error.is_usage() { 64 } else { 2 });
        }
    }
}

/// Whether the terminal on stderr should get colors: not when NO_COLOR is set to anything
/// (no-color.org) or TERM is dumb, and on Windows only when the console takes ANSI sequences.
fn color() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var_os("TERM").is_none_or(|t| t != "dumb")
        && ansi_console()
}

#[cfg(not(windows))]
fn ansi_console() -> bool {
    true
}

/// Turns on virtual-terminal processing for stderr; a console that refuses it gets plain text.
#[cfg(windows)]
fn ansi_console() -> bool {
    use std::os::windows::io::AsRawHandle;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleMode(console: *mut std::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(console: *mut std::ffi::c_void, mode: u32) -> i32;
    }
    let handle = std::io::stderr().as_raw_handle();
    let mut mode = 0;
    // SAFETY: the handle is this process's stderr and `mode` outlives both calls.
    unsafe {
        GetConsoleMode(handle, &mut mode) != 0
            && (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
                || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0)
    }
}
