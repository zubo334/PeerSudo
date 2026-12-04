//! Windows command lines. CreateProcess takes one string and each program splits
//! it itself (normally with the MSVC runtime's rules), so the broker builds the
//! string once, before signing: the approver sees exactly what will be passed.

/// Quotes one argument so the MSVC runtime and CommandLineToArgvW read it back unchanged.
fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The executable is always quoted; Windows paths cannot contain `"`.
pub fn command_line(executable: &str, args: &[String]) -> Result<String, String> {
    if args.iter().any(|a| a.contains('\0')) {
        return Err("arguments may not contain NUL".into());
    }
    Ok(std::iter::once(format!("\"{executable}\"")).chain(args.iter().map(|a| quote(a))).collect::<Vec<_>>().join(" "))
}

pub const MAX_SCRIPT: usize = 64 << 10;
pub const MAX_STDIN: usize = 16 << 10;

/// How an interpreter takes its script, and which bytes it expects in the file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Interpreter {
    /// Reads batch files in the console's (OEM) code page.
    Cmd,
    /// Reads UTF-8 only with a BOM (Windows PowerShell assumes ANSI otherwise).
    PowerShell,
    /// Gets the UTF-8 text as it is.
    Other,
}

impl Interpreter {
    pub fn of(executable: &str) -> Interpreter {
        let name = std::path::Path::new(executable).file_name().and_then(|n| n.to_str()).unwrap_or_default();
        match name.to_ascii_lowercase().as_str() {
            "cmd.exe" => Interpreter::Cmd,
            "powershell.exe" | "pwsh.exe" => Interpreter::PowerShell,
            _ => Interpreter::Other,
        }
    }
}

/// `%SystemRoot%\SystemTemp\PeerSudo`: only SYSTEM and administrators can write
/// there, unlike ProgramData, and the broker's own account cannot.
pub fn script_root() -> std::path::PathBuf {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    std::path::Path::new(&windows).join("SystemTemp").join("PeerSudo")
}

/// A fresh path for a script's copy: a new folder, so nothing can be there yet.
pub fn script_path(extension: &str) -> Result<String, String> {
    if extension.len() > 8 || !extension.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("unsupported script extension {extension:?}"));
    }
    let name = if extension.is_empty() { "script".to_string() } else { format!("script.{extension}") };
    let dir = script_root().join(hex::encode(peersudo_protocol::random_id()));
    Ok(dir.join(name).display().to_string())
}

/// The command line that hands `script` and `args` to `interpreter`.
pub fn script_command_line(interpreter: &str, script: &str, args: &[String]) -> Result<String, String> {
    let with_script = |before: &[&str]| -> Vec<String> {
        before.iter().map(|s| s.to_string()).chain([script.to_string()]).chain(args.iter().cloned()).collect()
    };
    match Interpreter::of(interpreter) {
        Interpreter::Cmd => cmd_line(interpreter, script, args),
        Interpreter::PowerShell => command_line(
            interpreter,
            &with_script(&["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]),
        ),
        Interpreter::Other => command_line(interpreter, &with_script(&[])),
    }
}

/// cmd.exe parses its own command line: `/s /c "..."` drops exactly the outer
/// quotes, and inside them `&|<>^()` are literal only between quotes. `"` and
/// `%` cannot be passed through faithfully, so they are refused.
fn cmd_line(cmd: &str, script: &str, args: &[String]) -> Result<String, String> {
    let mut line = format!("\"{cmd}\" /d /s /c \"\"{script}\"");
    for arg in args {
        if arg.contains(['"', '%', '\0', '\r', '\n']) {
            return Err(format!("cmd.exe cannot be passed {arg:?} faithfully: '\"', '%' and line breaks are refused"));
        }
        if arg.is_empty() || arg.contains([' ', '\t', '&', '|', '<', '>', '^', '(', ')', ',', ';', '=']) {
            line.push_str(&format!(" \"{arg}\""));
        } else {
            line.push(' ');
            line.push_str(arg);
        }
    }
    line.push('"');
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    fn parse(line: &str) -> Vec<String> {
        let wide: Vec<u16> = line.encode_utf16().chain([0]).collect();
        let mut n = 0;
        unsafe {
            let argv = CommandLineToArgvW(wide.as_ptr(), &mut n);
            let args = (0..n as usize)
                .map(|i| {
                    let p = *argv.add(i);
                    let len = (0..).take_while(|&j| *p.add(j) != 0).count();
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
                })
                .collect();
            LocalFree(argv.cast());
            args
        }
    }

    #[test]
    fn arguments_survive_windows_parsing() {
        let exe = r"C:\Program Files\Tool\tool.exe";
        let cases = [
            vec![],
            vec!["plain".to_string()],
            vec!["two words".into(), "".into()],
            vec![r#"say "hi""#.into(), r"C:\dir with space\".into(), r"trailing\".into()],
            vec![r#"\\"\"#.into(), "tab\there".into(), r"a\\b".into(), "日本語 引数".into()],
        ];
        for args in cases {
            let line = command_line(exe, &args).unwrap();
            let mut expected = vec![exe.to_string()];
            expected.extend(args.iter().cloned());
            assert_eq!(parse(&line), expected, "{line}");
        }
    }

    #[test]
    fn nul_is_refused() {
        assert!(command_line("a.exe", &["x\0y".into()]).is_err());
    }

    /// Runs a real batch file through the command line the broker would sign.
    #[test]
    fn cmd_scripts_get_their_arguments() {
        use std::os::windows::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("peersudo-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("echo args.cmd");
        // %N keeps the quotes, so the echo line itself does not act on `&` or `|`.
        std::fs::write(&script, "@echo [%1][%2][%3][%4]\r\n").unwrap();
        let cmd = r"C:\Windows\System32\cmd.exe";
        let args = ["two words".to_string(), "a&b|c>d".into(), "".into(), "plain".into()];
        let line = script_command_line(cmd, &script.display().to_string(), &args).unwrap();
        let tail = line.strip_prefix(&format!("\"{cmd}\" ")).unwrap();
        let out = std::process::Command::new(cmd).raw_arg(tail).output().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), r#"["two words"]["a&b|c>d"][""][plain]"#, "{line}");
        for bad in ["50%", "say \"hi\"", "a\nb"] {
            assert!(script_command_line(cmd, r"C:\s.cmd", &[bad.into()]).is_err());
        }
    }

    #[test]
    fn interpreters_get_the_script_before_its_arguments() {
        let ps = r"C:\Program Files\PowerShell\7\pwsh.exe";
        let line = script_command_line(ps, r"C:\t\script.ps1", &["-Name".into(), "two words".into()]).unwrap();
        assert_eq!(parse(&line)[1..], ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", r"C:\t\script.ps1", "-Name", "two words"]);
        let line = script_command_line(r"C:\Python\python.exe", r"C:\t\script.py", &["x".into()]).unwrap();
        assert_eq!(parse(&line)[1..], [r"C:\t\script.py", "x"]);
        assert!(script_path("p\\s1").is_err() && script_path("toolongext").is_err());
        assert!(script_path("ps1").unwrap().ends_with(r"\script.ps1") && script_path("").unwrap().ends_with(r"\script"));
    }
}
