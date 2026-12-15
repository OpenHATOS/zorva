//! Conservative, read-only verification of `USBGuard` mass-storage policy.

use crate::checks::CheckCommandRunner;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verification {
    /// An allowed device has a mass-storage interface.
    AllowedStorage,
    /// No allowed storage was found and new storage is blocked by a recognized policy.
    Verified,
    /// The active policy cannot be proven by this verifier.
    Unverified,
}

fn query(runner: &dyn CheckCommandRunner, args: &[&str]) -> Result<String, String> {
    let mut bounded = vec!["5s", "usbguard"];
    bounded.extend_from_slice(args);
    let (code, stdout, _) = runner.run("timeout", &bounded)?;
    if code != 0 {
        return Err(format!("USBGuard {} failed or timed out", args[0]));
    }
    Ok(stdout)
}

pub(crate) fn verify(runner: &dyn CheckCommandRunner) -> Result<Verification, String> {
    let allowed = query(runner, &["list-devices", "--allowed"])?;
    match allowed_storage(&allowed) {
        Some(true) => return Ok(Verification::AllowedStorage),
        Some(false) => {}
        None => return Ok(Verification::Unverified),
    }
    let insertion = query(runner, &["get-parameter", "InsertedDevicePolicy"])?;
    match insertion.trim() {
        "block" | "reject" => Ok(Verification::Verified),
        "apply-policy" => {
            let rules = query(runner, &["list-rules"])?;
            if first_rule_blocks_storage(&rules) {
                Ok(Verification::Verified)
            } else {
                Ok(Verification::Unverified)
            }
        }
        _ => Ok(Verification::Unverified),
    }
}

fn first_rule_blocks_storage(text: &str) -> bool {
    let Some(first) = text.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return false;
    };
    let mut fields: Vec<&str> = first.split_whitespace().collect();
    if fields.first().is_some_and(|field| {
        field
            .strip_suffix(':')
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
    }) {
        fields.remove(0);
    }
    matches!(
        fields.as_slice(),
        [
            "block" | "reject",
            "with-interface",
            "one-of",
            "{",
            "08:*:*",
            "}"
        ] | ["block" | "reject", "with-interface", "08:*:*"]
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Bare(String),
    Quoted,
    Open,
    Close,
}

// Quoted descriptors can contain arbitrary text; they must never be mistaken
// for structural fields such as `with-interface`.
fn tokenize(line: &str) -> Option<Vec<Token>> {
    let mut bytes = line.bytes().peekable();
    let mut result = Vec::new();
    while let Some(byte) = bytes.next() {
        match byte {
            b' ' | b'\t' | b'\r' => {}
            b'{' => result.push(Token::Open),
            b'}' => result.push(Token::Close),
            b'"' => {
                let mut closed = false;
                while let Some(next) = bytes.next() {
                    if next == b'\\' {
                        bytes.next()?;
                    } else if next == b'"' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return None;
                }
                result.push(Token::Quoted);
            }
            value if value.is_ascii_graphic() => {
                let mut word = vec![value];
                while let Some(&next) = bytes.peek() {
                    if next.is_ascii_whitespace() || matches!(next, b'{' | b'}' | b'"') {
                        break;
                    }
                    if !next.is_ascii_graphic() {
                        return None;
                    }
                    word.push(bytes.next()?);
                }
                result.push(Token::Bare(String::from_utf8(word).ok()?));
            }
            _ => return None,
        }
    }
    Some(result)
}

fn interface_class(token: &Token) -> Option<u8> {
    let Token::Bare(value) = token else {
        return None;
    };
    let parts: Vec<_> = value.split(':').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return None;
    }
    u8::from_str_radix(parts[0], 16).ok()
}

fn allowed_storage(text: &str) -> Option<bool> {
    let mut storage = false;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let tokens = tokenize(line)?;
        let [Token::Bare(id), Token::Bare(target), ..] = tokens.as_slice() else {
            return None;
        };
        if !id.strip_suffix(':').is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        }) || target != "allow"
        {
            return None;
        }
        let indices: Vec<_> = tokens
            .iter()
            .enumerate()
            .filter_map(|(index, token)| {
                (token == &Token::Bare("with-interface".to_owned())).then_some(index)
            })
            .collect();
        if indices.len() != 1 {
            return None;
        }
        let after = tokens.get(indices[0] + 1..)?;
        let (interfaces, trailing) = match after {
            [Token::Open, rest @ ..] => {
                let end = rest.iter().position(|token| *token == Token::Close)?;
                (&rest[..end], &rest[end + 1..])
            }
            [first, trailing @ ..] => (std::slice::from_ref(first), trailing),
            [] => return None,
        };
        // Newer USBGuard versions append this optional field. Do not ignore
        // arbitrary trailing tokens: they could conceal malformed interfaces.
        if !trailing.is_empty()
            && !matches!(trailing, [Token::Bare(name), Token::Quoted] if name == "with-connect-type")
        {
            return None;
        }
        if interfaces.is_empty() {
            return None;
        }
        for interface in interfaces {
            storage |= interface_class(interface)? == 0x08;
        }
    }
    Some(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct FakeRunner(BTreeMap<String, (i32, String)>);
    impl CheckCommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            if program != "timeout" || args.get(..2) != Some(&["5s", "usbguard"]) {
                return Err("unexpected command".into());
            }
            let key = args[2..].join(" ");
            let (code, output) = self
                .0
                .get(&key)
                .ok_or_else(|| format!("unexpected query {key}"))?;
            Ok((*code, output.clone(), String::new()))
        }
    }

    fn runner(devices: &str, insertion: &str, rules: &str) -> FakeRunner {
        FakeRunner(BTreeMap::from([
            ("list-devices --allowed".into(), (0, devices.into())),
            (
                "get-parameter InsertedDevicePolicy".into(),
                (0, insertion.into()),
            ),
            ("list-rules".into(), (0, rules.into())),
        ]))
    }

    #[test]
    fn allowed_device_parser_handles_interfaces_and_quoted_descriptors() {
        let keyboard =
            r#"1: allow id 1234:5678 name "with-interface 08:06:50" with-interface 03:01:01"#;
        assert_eq!(allowed_storage(keyboard), Some(false));
        let composite =
            r#"2: allow id abcd:1234 name "sample" with-interface { 03:01:01 08:06:50 }"#;
        assert_eq!(allowed_storage(composite), Some(true));
        assert_eq!(allowed_storage(""), Some(false));
        assert_eq!(
            allowed_storage(r#"1: allow id 1234:5678 name "with-interface 03:01:01""#),
            None
        );
        assert_eq!(allowed_storage("1: allow with-interface { }"), None);
        assert_eq!(allowed_storage("1: allow with-interface 03:*:*"), None);
        // USBGuard's documented output can append a quoted connection type.
        let keyboard_with_connection = r#"1: allow id 1234:5678 name "keyboard" with-interface { 03:01:01 03:00:00 } with-connect-type "unknown""#;
        assert_eq!(allowed_storage(keyboard_with_connection), Some(false));
        let storage_with_connection = r#"2: allow id 1234:5678 name "drive" with-interface 08:06:50 with-connect-type "hotplug""#;
        assert_eq!(allowed_storage(storage_with_connection), Some(true));
        assert_eq!(
            allowed_storage("1: allow with-interface 03:01:01 with-connect-type hotplug"),
            None
        );
        assert_eq!(
            allowed_storage(
                r#"1: allow with-interface 03:01:01 with-connect-type "hotplug" 08:06:50"#
            ),
            None
        );
        assert_eq!(
            allowed_storage(
                r#"1: allow with-interface 03:01:01 with-connect-type "hotplug" with-interface 08:06:50"#
            ),
            None
        );
        assert_eq!(
            allowed_storage("1: allow with-interface 03:01:01 08:06:50"),
            None
        );
        assert_eq!(
            allowed_storage("1: allow with-interface { 03:01:01 } extra"),
            None
        );
        assert_eq!(
            allowed_storage("1: allow with-interface 03:01:01 with-interface 08:06:50"),
            None
        );
        assert_eq!(
            allowed_storage("1: allow name \"unterminated with-interface 03:01:01"),
            None
        );
    }

    #[test]
    fn active_first_rule_must_unconditionally_cover_every_storage_interface() {
        assert!(first_rule_blocks_storage(
            "1: reject with-interface one-of { 08:*:* }\n2: allow"
        ));
        assert!(first_rule_blocks_storage("block with-interface 08:*:*"));
        assert!(!first_rule_blocks_storage(
            "1: allow\n2: reject with-interface one-of { 08:*:* }"
        ));
        assert!(!first_rule_blocks_storage(
            "reject with-interface equals { 08:*:* }"
        ));
        assert!(!first_rule_blocks_storage(
            "reject with-interface one-of { 08:*:* } if false"
        ));
        assert!(!first_rule_blocks_storage("# reject with-interface 08:*:*"));
    }

    #[test]
    fn verifies_only_known_active_policy_and_flags_allowed_storage() {
        let keyboard = "1: allow id 1234:5678 with-interface 03:01:01";
        assert_eq!(
            verify(&runner(
                keyboard,
                "apply-policy",
                "1: block with-interface one-of { 08:*:* }"
            ))
            .unwrap(),
            Verification::Verified
        );
        assert_eq!(
            verify(&runner(keyboard, "block", "")).unwrap(),
            Verification::Verified
        );
        assert_eq!(
            verify(&runner("1: allow with-interface 08:06:50", "block", "")).unwrap(),
            Verification::AllowedStorage
        );
        assert_eq!(
            verify(&runner(
                keyboard,
                "apply-policy",
                "1: allow\n2: block with-interface 08:*:*"
            ))
            .unwrap(),
            Verification::Unverified
        );
        assert_eq!(
            verify(&runner("1: allow name \"missing interface\"", "block", "")).unwrap(),
            Verification::Unverified
        );
        assert_eq!(
            verify(&runner(keyboard, "unexpected", "")).unwrap(),
            Verification::Unverified
        );
        let mut failure = runner(keyboard, "block", "");
        failure.0.get_mut("list-devices --allowed").unwrap().0 = 124;
        assert!(verify(&failure).is_err());
        let mut failure = runner(keyboard, "block", "");
        failure
            .0
            .get_mut("get-parameter InsertedDevicePolicy")
            .unwrap()
            .0 = 124;
        assert!(verify(&failure).is_err());
        let mut failure = runner(keyboard, "apply-policy", "");
        failure.0.get_mut("list-rules").unwrap().0 = 124;
        assert!(verify(&failure).is_err());
    }
}
