//! A small, dependency-free evaluator for portable Sigma behavioural rules.
//!
//! Only the subset needed for local endpoint events is supported: scalar
//! `key: value` headers, `tags`, `detection` selections with equality and the
//! `contains`, `startswith` and `endswith` modifiers, and a condition built
//! from selection names with `and`, `or` and parentheses.
//!
//! Hostile input is rejected: oversized documents, tab indentation, YAML
//! anchors or aliases, unknown modifiers, nesting deeper than four levels,
//! duplicate keys, unbalanced parentheses and references to unknown
//! selections all produce an error instead of a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::protection::{EventKind, SecurityEvent};

/// Maximum accepted document size.
pub const MAX_RULE_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 4;

/// Error returned for malformed or unsupported rule text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigmaError(String);

impl SigmaError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Human-readable reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SigmaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SigmaError {}

/// How a selection compares an event field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    /// Exact match.
    Equals(Vec<String>),
    /// Substring match.
    Contains(Vec<String>),
    /// Prefix match.
    StartsWith(Vec<String>),
    /// Suffix match.
    EndsWith(Vec<String>),
}

impl Matcher {
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Equals(items) => items.iter().any(|item| item == value),
            Self::Contains(items) => items.iter().any(|item| value.contains(item.as_str())),
            Self::StartsWith(items) => items.iter().any(|item| value.starts_with(item.as_str())),
            Self::EndsWith(items) => items.iter().any(|item| value.ends_with(item.as_str())),
        }
    }
}

/// One named selection: every field must match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    fields: BTreeMap<String, Matcher>,
}

/// Condition expression over selection names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// A selection name.
    Name(String),
    /// Both sides must match.
    And(Box<Condition>, Box<Condition>),
    /// Either side must match.
    Or(Box<Condition>, Box<Condition>),
}

/// Parsed Sigma rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigmaRule {
    /// Rule title.
    pub title: String,
    /// Stable rule identifier.
    pub id: String,
    /// Optional description.
    pub description: Option<String>,
    /// ATT&CK tags such as `attack.t1059.001`.
    pub tags: Vec<String>,
    /// Named selections.
    pub selections: BTreeMap<String, Selection>,
    /// Condition over the selection names.
    pub condition: Condition,
}

impl SigmaRule {
    /// ATT&CK technique identifiers without the `attack.` prefix.
    #[must_use]
    pub fn techniques(&self) -> Vec<String> {
        self.tags
            .iter()
            .filter_map(|tag| tag.strip_prefix("attack."))
            .map(str::to_ascii_uppercase)
            .collect()
    }

    /// Evaluates the rule against a flat field map.
    #[must_use]
    pub fn matches_fields(&self, fields: &BTreeMap<String, String>) -> bool {
        evaluate(&self.condition, &self.selections, fields)
    }

    /// Evaluates the rule against a security event.
    #[must_use]
    pub fn matches_event(&self, event: &SecurityEvent) -> bool {
        self.matches_fields(&event_fields(event))
    }
}

/// Builds the flat field map used by rule evaluation.
#[must_use]
pub fn event_fields(event: &SecurityEvent) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    fields.insert("target".to_owned(), event.target.clone());
    fields.insert("summary".to_owned(), event.summary.clone());
    fields.insert(
        "rule_name".to_owned(),
        event.rule_name.clone().unwrap_or_default(),
    );
    fields.insert("kind".to_owned(), kind_name(event.kind).to_owned());
    if let Some(outcome) = event.execution_outcome {
        fields.insert("execution_outcome".to_owned(), outcome.as_str().to_owned());
    }
    if let Some(process) = &event.process {
        fields.insert("process.comm".to_owned(), process.process.comm.clone());
        fields.insert(
            "process.exe".to_owned(),
            process.process.exe.clone().unwrap_or_default(),
        );
        fields.insert(
            "process.cmdline".to_owned(),
            process.process.cmdline.clone().unwrap_or_default(),
        );
        fields.insert("process.lineage".to_owned(), process.lineage.clone());
    }
    fields
}

fn kind_name(kind: EventKind) -> &'static str {
    match kind {
        EventKind::NetworkIpBlocked => "network_ip_blocked",
        EventKind::NetworkFqdnBlocked => "network_fqdn_blocked",
        EventKind::FileMalicious => "file_malicious",
        EventKind::FileQuarantined => "file_quarantined",
        EventKind::FileRestored => "file_restored",
        EventKind::SampleUploaded => "sample_uploaded",
        EventKind::FeedUpdated => "feed_updated",
        EventKind::FeedRollback => "feed_rollback",
        EventKind::SuspiciousProcessChain => "suspicious_process_chain",
        EventKind::RansomwareCanaryTripped => "ransomware_canary_tripped",
        EventKind::RansomwareEntropyBurst => "ransomware_entropy_burst",
        EventKind::PersistenceChanged => "persistence_changed",
        EventKind::IntegrityChanged => "integrity_changed",
        EventKind::UsbDeviceAttached => "usb_device_attached",
        EventKind::ExecutionBlocked => "execution_blocked",
    }
}

fn evaluate(
    condition: &Condition,
    selections: &BTreeMap<String, Selection>,
    fields: &BTreeMap<String, String>,
) -> bool {
    match condition {
        Condition::Name(name) => selections.get(name).is_some_and(|selection| {
            selection.fields.iter().all(|(field, matcher)| {
                fields
                    .get(field)
                    .is_some_and(|value| matcher.matches(value))
            })
        }),
        Condition::And(left, right) => {
            evaluate(left, selections, fields) && evaluate(right, selections, fields)
        }
        Condition::Or(left, right) => {
            evaluate(left, selections, fields) || evaluate(right, selections, fields)
        }
    }
}

#[derive(Debug)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

fn lines(text: &str) -> Result<Vec<Line<'_>>, SigmaError> {
    let mut out = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        if raw.trim().is_empty() || raw.trim_start().starts_with('#') {
            continue;
        }
        if raw.contains('\t') {
            return Err(SigmaError::new(format!(
                "line {} uses a tab for indentation",
                number + 1
            )));
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent % 2 != 0 {
            return Err(SigmaError::new(format!(
                "line {} has an odd indentation",
                number + 1
            )));
        }
        let text = raw.trim();
        if text.starts_with('&') || text.starts_with('*') {
            return Err(SigmaError::new(format!(
                "line {} uses a YAML anchor or alias",
                number + 1
            )));
        }
        if indent / 2 > MAX_DEPTH {
            return Err(SigmaError::new(format!(
                "line {} nests deeper than {MAX_DEPTH} levels",
                number + 1
            )));
        }
        out.push(Line { indent, text });
    }
    Ok(out)
}

fn split_key(value: &str) -> Result<(&str, Option<&str>), SigmaError> {
    let Some((key, rest)) = value.split_once(':') else {
        return Err(SigmaError::new(format!(
            "expected `key: value`, found `{value}`"
        )));
    };
    let key = key.trim();
    if key.is_empty() {
        return Err(SigmaError::new("empty key"));
    }
    let rest = rest.trim();
    Ok((key, (!rest.is_empty()).then_some(rest)))
}

fn scalar(value: &str) -> Result<String, SigmaError> {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return Ok(trimmed[1..trimmed.len() - 1].to_owned());
    }
    if trimmed.contains('"') || trimmed.contains('\'') {
        return Err(SigmaError::new(format!("unbalanced quote in `{trimmed}`")));
    }
    Ok(trimmed.to_owned())
}

fn scalar_list(value: &str) -> Result<Vec<String>, SigmaError> {
    let trimmed = value.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(SigmaError::new(format!(
            "expected a list, found `{trimmed}`"
        )));
    }
    trimmed[1..trimmed.len() - 1]
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(scalar)
        .collect()
}

/// Parses one Sigma rule from the supported YAML subset.
///
/// # Errors
///
/// Returns [`SigmaError`] when the document is oversized, uses unsupported
/// YAML features, has an invalid structure, or names an unknown selection.
#[expect(
    clippy::too_many_lines,
    reason = "linear parser over header, tags, selections and condition"
)]
pub fn parse_rule(text: &str) -> Result<SigmaRule, SigmaError> {
    if text.len() > MAX_RULE_BYTES {
        return Err(SigmaError::new(format!(
            "rule is larger than {MAX_RULE_BYTES} bytes"
        )));
    }
    let lines = lines(text)?;
    let mut title = None;
    let mut id = None;
    let mut description = None;
    let mut tags = Vec::new();
    let mut selections: BTreeMap<String, Selection> = BTreeMap::new();
    let mut condition = None;
    let mut index = 0;
    while index < lines.len() {
        let line = &lines[index];
        if line.indent != 0 {
            return Err(SigmaError::new(format!(
                "unexpected indentation at `{}`",
                line.text
            )));
        }
        let (key, value) = split_key(line.text)?;
        match key {
            "title" => title = value.map(scalar).transpose()?,
            "id" => id = value.map(scalar).transpose()?,
            "description" => description = value.map(scalar).transpose()?,
            "tags" => {
                let mut collected = value.map(scalar_list).transpose()?.unwrap_or_default();
                index += 1;
                while index < lines.len() && lines[index].indent == 2 {
                    let item = lines[index].text;
                    let Some(item) = item.strip_prefix('-') else {
                        return Err(SigmaError::new(format!(
                            "expected a list item, found `{item}`"
                        )));
                    };
                    collected.push(scalar(item)?);
                    index += 1;
                }
                tags = collected;
                continue;
            }
            "detection" => {
                if value.is_some() {
                    return Err(SigmaError::new("detection must be a block"));
                }
                index += 1;
                while index < lines.len() && lines[index].indent >= 2 {
                    let entry = &lines[index];
                    if entry.indent == 2 {
                        let (name, name_value) = split_key(entry.text)?;
                        if name == "condition" {
                            let Some(expression) = name_value else {
                                return Err(SigmaError::new("condition is empty"));
                            };
                            condition = Some(parse_condition(expression)?);
                            index += 1;
                            continue;
                        }
                        if name_value.is_some() {
                            return Err(SigmaError::new(format!(
                                "selection `{name}` must be a block"
                            )));
                        }
                        if selections.contains_key(name) {
                            return Err(SigmaError::new(format!("duplicate selection `{name}`")));
                        }
                        let mut fields = BTreeMap::new();
                        index += 1;
                        while index < lines.len() && lines[index].indent == 4 {
                            let (field, field_value) = split_key(lines[index].text)?;
                            let name = field.split_once('|').map_or(field, |(name, _)| name);
                            if fields.contains_key(name) {
                                return Err(SigmaError::new(format!("duplicate field `{field}`")));
                            }
                            let values = if let Some(field_value) = field_value {
                                if field_value.trim().starts_with('[') {
                                    scalar_list(field_value)?
                                } else {
                                    vec![scalar(field_value)?]
                                }
                            } else {
                                index += 1;
                                let mut values = Vec::new();
                                while index < lines.len() && lines[index].indent == 6 {
                                    let item = lines[index].text;
                                    let Some(item) = item.strip_prefix('-') else {
                                        return Err(SigmaError::new(format!(
                                            "expected a list item, found `{item}`"
                                        )));
                                    };
                                    values.push(scalar(item)?);
                                    index += 1;
                                }
                                if values.is_empty() {
                                    return Err(SigmaError::new(format!(
                                        "field `{field}` has no value"
                                    )));
                                }
                                values
                            };
                            fields.insert(name.to_owned(), matcher(field, values)?);
                            if field_value.is_none() {
                                continue;
                            }
                            index += 1;
                        }
                        if fields.is_empty() {
                            return Err(SigmaError::new(format!(
                                "selection `{name}` has no fields"
                            )));
                        }
                        selections.insert(name.to_owned(), Selection { fields });
                        continue;
                    }
                    if entry.indent == 4 {
                        return Err(SigmaError::new(format!(
                            "field `{}` is outside a selection",
                            entry.text
                        )));
                    }
                    break;
                }
                continue;
            }
            _ => {
                // Unknown header keys are ignored for portability.
            }
        }
        index += 1;
    }
    let condition = condition.ok_or_else(|| SigmaError::new("the rule has no condition"))?;
    let mut referenced = BTreeSet::new();
    collect_names(&condition, &mut referenced);
    if referenced.is_empty() || !referenced.iter().all(|name| selections.contains_key(name)) {
        return Err(SigmaError::new(
            "the condition references an unknown selection",
        ));
    }
    Ok(SigmaRule {
        title: title.ok_or_else(|| SigmaError::new("the rule has no title"))?,
        id: id.ok_or_else(|| SigmaError::new("the rule has no id"))?,
        description,
        tags,
        selections,
        condition,
    })
}

fn matcher(field: &str, values: Vec<String>) -> Result<Matcher, SigmaError> {
    let (name, modifier) = field
        .split_once('|')
        .map_or((field, None), |(name, modifier)| (name, Some(modifier)));
    let matcher = match modifier {
        None | Some("equals") => Matcher::Equals(values),
        Some("contains") => Matcher::Contains(values),
        Some("startswith") => Matcher::StartsWith(values),
        Some("endswith") => Matcher::EndsWith(values),
        Some(other) => {
            return Err(SigmaError::new(format!(
                "unsupported modifier `{other}` on `{name}`"
            )));
        }
    };
    Ok(matcher)
}

fn parse_condition(text: &str) -> Result<Condition, SigmaError> {
    let mut tokens = tokenize_condition(text)?;
    let condition = parse_or(&mut tokens)?;
    if !tokens.is_empty() {
        return Err(SigmaError::new(format!(
            "unexpected token `{}` in the condition",
            tokens[0]
        )));
    }
    Ok(condition)
}

fn tokenize_condition(text: &str) -> Result<Vec<String>, SigmaError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for character in text.chars() {
        match character {
            '(' | ')' => {
                if !current.trim().is_empty() {
                    tokens.push(current.trim().to_owned());
                    current.clear();
                }
                tokens.push(character.to_string());
            }
            _ if character.is_whitespace() => {
                if !current.trim().is_empty() {
                    tokens.push(current.trim().to_owned());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    if !current.trim().is_empty() {
        tokens.push(current.trim().to_owned());
    }
    if tokens.is_empty() {
        return Err(SigmaError::new("the condition is empty"));
    }
    Ok(tokens)
}

fn parse_or(tokens: &mut Vec<String>) -> Result<Condition, SigmaError> {
    let mut left = parse_and(tokens)?;
    while tokens
        .first()
        .is_some_and(|token| token.eq_ignore_ascii_case("or"))
    {
        tokens.remove(0);
        let right = parse_and(tokens)?;
        left = Condition::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &mut Vec<String>) -> Result<Condition, SigmaError> {
    let mut left = parse_atom(tokens)?;
    while tokens
        .first()
        .is_some_and(|token| token.eq_ignore_ascii_case("and"))
    {
        tokens.remove(0);
        let right = parse_atom(tokens)?;
        left = Condition::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_atom(tokens: &mut Vec<String>) -> Result<Condition, SigmaError> {
    let Some(token) = tokens.first().cloned() else {
        return Err(SigmaError::new("the condition ends early"));
    };
    if token == "(" {
        tokens.remove(0);
        let inner = parse_or(tokens)?;
        if tokens.first().map(String::as_str) != Some(")") {
            return Err(SigmaError::new("unbalanced parentheses"));
        }
        tokens.remove(0);
        return Ok(inner);
    }
    if token == ")" {
        return Err(SigmaError::new("unbalanced parentheses"));
    }
    if token.eq_ignore_ascii_case("and") || token.eq_ignore_ascii_case("or") {
        return Err(SigmaError::new(format!("unexpected operator `{token}`")));
    }
    tokens.remove(0);
    Ok(Condition::Name(token))
}

fn collect_names(condition: &Condition, out: &mut BTreeSet<String>) {
    match condition {
        Condition::Name(name) => {
            out.insert(name.clone());
        }
        Condition::And(left, right) | Condition::Or(left, right) => {
            collect_names(left, out);
            collect_names(right, out);
        }
    }
}

/// Curated baseline rules shipped with the agent.
pub const BASELINE_RULES: [&str; 3] = [
    r"title: Execution blocked in a temporary directory
id: zorva-sigma-0001
description: A blocked execution referenced a temporary path.
tags:
  - attack.t1059
detection:
  selection:
    kind: execution_blocked
    execution_outcome: blocked
    target|contains: /tmp/
  condition: selection
",
    r"title: Interactive shell command line
id: zorva-sigma-0002
description: A process command line requests an interactive shell.
tags:
  - attack.t1059.004
detection:
  selection:
    process.cmdline|contains:
      - bash -i
      - sh -i
  condition: selection
",
    r"title: Startup configuration changed under /etc
id: zorva-sigma-0003
description: A persistence change touched a system configuration path.
tags:
  - attack.t1543.002
detection:
  kind_match:
    kind: persistence_changed
  path_match:
    target|startswith: /etc/
  condition: kind_match and path_match
",
];

/// Parses the curated baseline rules.
///
/// # Errors
///
/// Returns [`SigmaError`] when a bundled rule fails to parse, which indicates
/// a programming error in the constants rather than bad operator input.
pub fn baseline_rules() -> Result<Vec<SigmaRule>, SigmaError> {
    BASELINE_RULES.iter().map(|text| parse_rule(text)).collect()
}

#[cfg(test)]
mod tests {
    use super::{SigmaError, baseline_rules, event_fields, parse_rule};
    use crate::protection::{
        AlertSeverity, EventKind, ProcessContext, ProcessNode, SecurityEvent, Timestamp,
    };

    fn parse(text: &str) -> Result<super::SigmaRule, SigmaError> {
        parse_rule(text)
    }

    fn event(kind: EventKind, target: &str, cmdline: Option<&str>) -> SecurityEvent {
        SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: uuid::Uuid::nil(),
            kind,
            mitre_techniques: crate::protection::event_techniques(kind),
            severity: AlertSeverity::High,
            summary: "test".to_owned(),
            target: target.to_owned(),
            rule_name: None,
            occurred_at: Timestamp::now(),
            process: cmdline.map(|cmdline| ProcessContext {
                process: ProcessNode {
                    pid: 1,
                    ppid: 0,
                    uid: Some(0),
                    comm: "bash".to_owned(),
                    exe: Some("/usr/bin/bash".to_owned()),
                    executable_unlinked: None,
                    cmdline: Some(cmdline.to_owned()),
                    sha256: None,
                    started_at: Timestamp::now(),
                },
                ancestors: Vec::new(),
                lineage: "bash(1)".to_owned(),
                lineage_complete: None,
            }),
        }
    }

    #[test]
    fn parses_and_matches_the_baseline_rules() {
        let rules = baseline_rules().expect("baseline rules parse");
        assert_eq!(rules.len(), 3);
        assert!(rules[0].techniques().contains(&"T1059".to_owned()));

        let mut temporary = event(EventKind::ExecutionBlocked, "/tmp/dropped", None);
        for outcome in [
            None,
            Some(crate::protection::ExecutionOutcome::Audited),
            Some(crate::protection::ExecutionOutcome::Unconfirmed),
        ] {
            temporary.execution_outcome = outcome;
            assert!(!rules[0].matches_event(&temporary));
            if let Some(outcome) = outcome {
                assert_eq!(
                    event_fields(&temporary)["execution_outcome"],
                    serde_json::to_value(outcome).unwrap().as_str().unwrap()
                );
            } else {
                assert!(!event_fields(&temporary).contains_key("execution_outcome"));
            }
        }
        temporary.execution_outcome = Some(crate::protection::ExecutionOutcome::Blocked);
        assert!(rules[0].matches_event(&temporary));
        assert_eq!(
            event_fields(&temporary)
                .get("execution_outcome")
                .map(String::as_str),
            Some("blocked")
        );

        let shell = event(EventKind::SuspiciousProcessChain, "bash", Some("bash -i"));
        assert!(rules.iter().any(|rule| rule.matches_event(&shell)));

        let persistence = event(EventKind::PersistenceChanged, "/etc/cron.d/x", None);
        assert!(rules.iter().any(|rule| rule.matches_event(&persistence)));
    }

    #[test]
    fn matches_lists_and_conditions_with_parentheses() {
        let rule = parse(
            r"title: either
id: zorva-test-0001
detection:
  first:
    kind: execution_blocked
  second:
    target|endswith:
      - .sh
      - .py
  condition: (first or second)
",
        )
        .expect("parse rule");
        let fields = event_fields(&event(EventKind::ExecutionBlocked, "/tmp/a", None));
        assert!(rule.matches_fields(&fields));
        let fields = event_fields(&event(EventKind::FeedUpdated, "/tmp/a.py", None));
        assert!(rule.matches_fields(&fields));
        let fields = event_fields(&event(EventKind::FeedUpdated, "/tmp/a.bin", None));
        assert!(!rule.matches_fields(&fields));
    }

    #[test]
    fn rejects_hostile_or_malformed_yaml_without_panicking() {
        let cases = [
            "title: tabs\nid: x\ndetection:\n\tselection:\n\t\tkind: x\n  condition: selection\n",
            "title: unknown modifier\nid: x\ndetection:\n  selection:\n    target|regex: .*\n  condition: selection\n",
            "title: bad condition\nid: x\ndetection:\n  selection:\n    kind: x\n  condition: missing\n",
            "title: anchor\nid: x\ntags: &tags [attack.t1059]\ndetection:\n  selection:\n    kind: x\n  condition: selection\n",
            "title: unbalanced\nid: x\ndetection:\n  selection:\n    kind: x\n  condition: (selection\n",
            "title: deep\nid: x\ndetection:\n  selection:\n    kind: x\n  condition: selection\n  extra:\n    a:\n      b:\n",
        ];
        for case in cases {
            assert!(parse(case).is_err(), "case should fail: {case}");
        }
        let oversized = format!(
            "title: big\nid: x\ndetection:\n  selection:\n    kind: {}\n  condition: selection\n",
            "a".repeat(super::MAX_RULE_BYTES)
        );
        assert!(parse(&oversized).is_err());
    }
}
