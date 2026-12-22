//! Decision to start a script.

use zorva_core::deep_scan::{UnknownScriptAction, Verdict};
use zorva_ipc::scripts::ScriptList;

/// What is known about a script.
#[derive(Debug, Clone, Copy)]
pub(super) struct Facts {
    pub(super) list: ScriptList,
    pub(super) verdict: Option<Verdict>,
    /// Action of the policy for a script without a verdict.
    pub(super) unknown: UnknownScriptAction,
}

/// What the command does with the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    Start,
    Ask,
    /// The script does not start. The value is the reason for the user.
    Refuse(&'static str),
}

/// Decides from the lists, the verdict and the policy. `yes` replaces the answer of the user
/// only for a script that is known to be good.
pub(super) fn decide(facts: Facts, yes: bool) -> Decision {
    const BLOCKED: Decision =
        Decision::Refuse("the policy of this computer does not permit a script without a verdict");
    let confirmed = if yes { Decision::Start } else { Decision::Ask };
    match (facts.list, facts.verdict) {
        (ScriptList::Deny, _) => Decision::Refuse("the script is on the deny list"),
        (_, Some(Verdict::Malicious)) => Decision::Refuse("the verdict is malicious"),
        (ScriptList::Allow, _) | (_, Some(Verdict::Clean)) => confirmed,
        (_, Some(Verdict::Suspicious)) => match facts.unknown {
            UnknownScriptAction::Block => {
                Decision::Refuse("the policy of this computer does not permit a suspicious script")
            }
            UnknownScriptAction::Allow | UnknownScriptAction::AskUser => Decision::Ask,
        },
        (ScriptList::None, None | Some(Verdict::Unknown)) => match facts.unknown {
            UnknownScriptAction::Allow => Decision::Start,
            UnknownScriptAction::AskUser => Decision::Ask,
            UnknownScriptAction::Block => BLOCKED,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_combination_has_the_correct_decision() {
        use UnknownScriptAction::{Allow, AskUser, Block};
        use Verdict::{Clean, Malicious, Suspicious, Unknown};
        let known = [
            None,
            Some(Clean),
            Some(Suspicious),
            Some(Malicious),
            Some(Unknown),
        ];
        let start = |list, verdict, unknown, yes| match decide(
            Facts {
                list,
                verdict,
                unknown,
            },
            yes,
        ) {
            Decision::Start => "start",
            Decision::Ask => "ask",
            Decision::Refuse(reason) => {
                assert_ne!(reason, "");
                "refuse"
            }
        };
        for unknown in [Allow, AskUser, Block] {
            for yes in [false, true] {
                let confirmed = if yes { "start" } else { "ask" };
                for verdict in known {
                    assert_eq!(start(ScriptList::Deny, verdict, unknown, yes), "refuse");
                }
                let none = ScriptList::None;
                assert_eq!(start(ScriptList::Allow, None, unknown, yes), confirmed);
                assert_eq!(start(none, Some(Clean), unknown, yes), confirmed);
                assert_eq!(start(none, Some(Malicious), unknown, yes), "refuse");
                let block = unknown == Block;
                let expected = if block { "refuse" } else { "ask" };
                // A warning never starts without a person.
                assert_eq!(start(none, Some(Suspicious), unknown, yes), expected);
                let expected = if unknown == Allow { "start" } else { expected };
                assert_eq!(start(none, None, unknown, yes), expected);
                assert_eq!(start(none, Some(Unknown), unknown, yes), expected);
            }
        }
    }
}
