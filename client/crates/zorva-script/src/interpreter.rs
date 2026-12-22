//! Interpreter that starts a script.

/// Number of bytes at the start of a script that can name an interpreter.
pub const MAX_FIRST_LINE: usize = 256;

/// Returns the interpreter with its option. `option` has priority, then the first line of the
/// script. The default is `sh`.
///
/// # Errors
///
/// Returns the reason when `option` is not the name or path of one program, or when the first
/// line has no program.
pub fn select(option: Option<&str>, script: &[u8]) -> Result<Vec<String>, String> {
    if let Some(name) = option {
        let valid = !name.is_empty()
            && !name.starts_with('-')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-/".contains(c));
        return if valid {
            Ok(vec![name.to_owned()])
        } else {
            Err(format!("`{name}` is not an interpreter name"))
        };
    }
    let Some(line) = script.strip_prefix(b"#!") else {
        return Ok(vec!["sh".to_owned()]);
    };
    let line = &line[..line.len().min(MAX_FIRST_LINE)];
    let line = line.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    // The kernel gives all text after the program as one argument.
    let argv: Vec<String> = line
        .trim()
        .splitn(2, char::is_whitespace)
        .map(|word| word.trim().to_owned())
        .filter(|word| !word.is_empty())
        .collect();
    if argv.is_empty() {
        return Err("the first line of the script has no interpreter".to_owned());
    }
    Ok(argv)
}

/// Returns the program that must be on the computer. `env` starts the program that its first
/// argument names.
#[must_use]
pub fn program(argv: &[String]) -> &str {
    match argv {
        [env, name, ..] if env.ends_with("/env") && !name.starts_with('-') => name,
        [program, ..] => program,
        [] => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_option_comes_before_the_first_line_and_sh_is_the_default() {
        for (option, script, argv, name) in [
            (Some("bash"), "#!/bin/zsh\n", &["bash"][..], "bash"),
            (Some("/bin/ksh"), "", &["/bin/ksh"], "/bin/ksh"),
            (
                None,
                "#!/usr/bin/env python3\nx",
                &["/usr/bin/env", "python3"],
                "python3",
            ),
            (
                None,
                "#! /bin/bash -e -u\n",
                &["/bin/bash", "-e -u"],
                "/bin/bash",
            ),
            (None, "#!/bin/sh\r\n", &["/bin/sh"], "/bin/sh"),
            (None, "echo hello", &["sh"], "sh"),
            (None, "", &["sh"], "sh"),
        ] {
            let found = select(option, script.as_bytes()).unwrap();
            assert_eq!(found, argv, "{script:?}");
            assert_eq!(program(&found), name);
        }
    }

    #[test]
    fn an_option_that_is_not_one_program_is_refused() {
        for option in ["", "-c", "bash -c x", "bash;id", "$SHELL"] {
            assert!(select(Some(option), b"").is_err(), "{option:?}");
        }
        assert!(select(None, b"#!\n").is_err());
    }
}
