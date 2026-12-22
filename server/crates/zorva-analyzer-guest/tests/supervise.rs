//! `supervise` reaps all child processes, as PID 1 must do. It would also take
//! the children of parallel tests, so this file must have only one test.

use std::process::Command;

use zorva_analyzer_guest::init::supervise;

#[test]
fn supervise_reports_the_exit_status_of_the_command() {
    assert!(supervise(&mut Command::new("true")).unwrap());
    assert!(!supervise(&mut Command::new("false")).unwrap());
}
