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
}
