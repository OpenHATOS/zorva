//! Tests for the verdict rules and the report.

use std::time::Duration;

use zorva_analyzer::network::NetworkRecord;
use zorva_analyzer::report::dynamic_report;
use zorva_analyzer::report::{RunInfo, build_report};
use zorva_analyzer::verdict::{DynamicOutcome, RunContext, failed_run, score, score_static};
use zorva_analyzer_guest::dynamic::results::{
    Connection, DynamicRunResult, Persistence, PersistenceKind, ProcessEvent, SampleExit, Tracer,
};
use zorva_analyzer_guest::results::{
    BinaryFormat, CapaResult, Capability, FileTypeResult, FlossResult, Limit, LimitHit,
    ScriptFinding, ScriptRule, Severity, ShellCheckFinding, SignatureCheck, SignatureKind,
    StaticRunResult, ToolError, UnpackedFile, YaraHit,
};
use zorva_core::deep_scan::{NetworkProfile, ReportLimit, ReportRequest, StaticReport, Verdict};

const HOST: RunContext<'static> = RunContext {
    yara_expected: true,
    yara_incomplete: false,
    source_host: None,
};

fn with_type(mime: &str, format: BinaryFormat) -> StaticRunResult {
    StaticRunResult {
        file_type: Some(FileTypeResult {
            mime: mime.to_owned(),
            format,
            packed: false,
            program: false,
            appimage: false,
        }),
        ..StaticRunResult::default()
    }
}

fn elf() -> StaticRunResult {
    with_type("application/x-pie-executable", BinaryFormat::Elf)
}

fn yara(severity: Severity) -> YaraHit {
    YaraHit {
        rule: "Miner".to_owned(),
        namespace: "community".to_owned(),
        tags: vec![],
        severity_hint: severity,
        path: "sample".to_owned(),
    }
}

fn script(rule: ScriptRule, severity: Severity, hosts: &[&str]) -> ScriptFinding {
    ScriptFinding {
        rule,
        severity,
        path: "sample".to_owned(),
        line: 3,
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
    }
}

fn trusted_rpm() -> SignatureCheck {
    SignatureCheck {
        kind: SignatureKind::Rpm,
        path: "sample".to_owned(),
        valid: true,
        signer: Some("ABCD".to_owned()),
        trusted_key: true,
    }
}

fn error(tool: &str) -> ToolError {
    ToolError {
        tool: tool.to_owned(),
        message: "exit code 2".to_owned(),
    }
}

/// Returns the verdict and the identifier of the first reason.
fn verdict(result: &StaticRunResult, context: RunContext<'_>) -> (Verdict, String) {
    let trace = score_static(result, context);
    let id = trace
        .reasons
        .first()
        .map_or_else(String::new, |reason| reason.rule_id.clone());
    (trace.verdict, id)
}

#[test]
fn verdict_rules_have_stable_identifiers() {
    let cases: Vec<(StaticRunResult, Verdict, &str)> = vec![
        (elf(), Verdict::Clean, ""),
        (
            StaticRunResult {
                clamav_hits: vec!["Eicar-Test-Signature".to_owned()],
                ..with_type("text/plain", BinaryFormat::Other)
            },
            Verdict::Malicious,
            "clamav.Eicar-Test-Signature",
        ),
        (
            StaticRunResult {
                yara_hits: vec![yara(Severity::Malicious)],
                ..elf()
            },
            Verdict::Malicious,
            "yara.community.Miner",
        ),
        (
            StaticRunResult {
                yara_hits: vec![yara(Severity::Suspicious)],
                ..elf()
            },
            Verdict::Suspicious,
            "yara.community.Miner",
        ),
        (
            StaticRunResult {
                yara_hits: vec![yara(Severity::Info)],
                ..elf()
            },
            Verdict::Clean,
            "",
        ),
        (
            StaticRunResult {
                file_type: Some(FileTypeResult {
                    mime: "application/x-executable".to_owned(),
                    format: BinaryFormat::Elf,
                    packed: true,
                    program: false,
                    appimage: false,
                }),
                ..StaticRunResult::default()
            },
            Verdict::Suspicious,
            "elf.packed",
        ),
        (
            StaticRunResult {
                limits: vec![LimitHit {
                    limit: Limit::MaxDepth,
                    subject: "a.zip".to_owned(),
                }],
                ..elf()
            },
            Verdict::Suspicious,
            "run.limit_reached",
        ),
        (
            with_type("image/png", BinaryFormat::Other),
            Verdict::Unknown,
            "run.unsupported_type",
        ),
        (
            StaticRunResult::default(),
            Verdict::Unknown,
            "run.unsupported_type",
        ),
        (
            with_type("application/zip", BinaryFormat::Other),
            Verdict::Unknown,
            "run.not_unpacked",
        ),
    ];
    for (result, expected, id) in cases {
        assert_eq!(
            verdict(&result, HOST),
            (expected, id.to_owned()),
            "{result:?}"
        );
    }
    for (rule, id) in [
        (ScriptRule::DownloadExecute, "script.download_execute"),
        (ScriptRule::DecodeExecute, "script.decode_execute"),
        (ScriptRule::ServiceCreate, "script.service_create"),
        (ScriptRule::CredentialRead, "script.credential_read"),
    ] {
        for (severity, expected) in [
            (Severity::Suspicious, Verdict::Suspicious),
            (Severity::Malicious, Verdict::Malicious),
        ] {
            let result = StaticRunResult {
                script_findings: vec![script(rule, severity, &[])],
                ..with_type("text/x-shellscript", BinaryFormat::Other)
            };
            assert_eq!(verdict(&result, HOST), (expected, id.to_owned()));
        }
    }
}

#[test]
fn verdict_uses_the_highest_result() {
    let result = StaticRunResult {
        yara_hits: vec![yara(Severity::Suspicious), yara(Severity::Malicious)],
        tool_errors: vec![error("clamscan")],
        ..with_type("image/png", BinaryFormat::Other)
    };
    let trace = score_static(&result, HOST);
    assert_eq!(trace.verdict, Verdict::Malicious);
    assert_eq!(trace.reasons[0].verdict, Verdict::Malicious);
    assert_eq!(trace.reasons.len(), 4, "other reasons stay in the report");

    let suspicious = StaticRunResult {
        yara_hits: vec![yara(Severity::Suspicious)],
        ..result
    };
    assert_eq!(verdict(&suspicious, HOST).0, Verdict::Suspicious);
}

#[test]
fn verdict_is_not_clean_when_a_necessary_scan_did_not_run() {
    let timeout = |tool: &str| LimitHit {
        limit: Limit::ToolTimeout,
        subject: tool.to_owned(),
    };
    for result in [
        StaticRunResult {
            tool_errors: vec![error("clamscan")],
            ..elf()
        },
        StaticRunResult {
            limits: vec![timeout("clamscan")],
            ..elf()
        },
        StaticRunResult {
            tool_errors: vec![error("yr")],
            ..elf()
        },
        StaticRunResult {
            tool_errors: vec![error("clamscan")],
            signatures: vec![trusted_rpm()],
            ..elf()
        },
    ] {
        assert_eq!(
            verdict(&result, HOST),
            (Verdict::Unknown, "run.scan_incomplete".to_owned())
        );
    }
    // Without YARA sources in the configuration, there is no YARA scan.
    let no_rules = StaticRunResult {
        tool_errors: vec![error("yr")],
        ..elf()
    };
    assert_eq!(verdict(&no_rules, RunContext::default()).0, Verdict::Clean);
    // These tools give information, not a verdict.
    let no_floss = StaticRunResult {
        tool_errors: vec![error("capa")],
        limits: vec![timeout("floss")],
        ..elf()
    };
    assert_eq!(verdict(&no_floss, HOST).0, Verdict::Clean);
}

#[test]
fn verdict_with_a_trusted_signature_ignores_only_suspicious_rules() {
    let suspicious = StaticRunResult {
        signatures: vec![trusted_rpm()],
        script_findings: vec![script(ScriptRule::ServiceCreate, Severity::Suspicious, &[])],
        unpacked: vec![unpacked()],
        ..with_type("application/x-rpm", BinaryFormat::Other)
    };
    let trace = score_static(&suspicious, HOST);
    assert_eq!(trace.verdict, Verdict::Clean);
    assert_eq!(trace.trusted_signature.as_deref(), Some("ABCD"));
    assert_eq!(trace.reasons[0].rule_id, "signature.trusted");

    let malicious = StaticRunResult {
        clamav_hits: vec!["X".to_owned()],
        ..suspicious.clone()
    };
    assert_eq!(verdict(&malicious, HOST).0, Verdict::Malicious);

    for signature in [
        SignatureCheck {
            valid: false,
            ..trusted_rpm()
        },
        SignatureCheck {
            trusted_key: false,
            ..trusted_rpm()
        },
        SignatureCheck {
            path: "inner.rpm".to_owned(),
            ..trusted_rpm()
        },
    ] {
        let result = StaticRunResult {
            signatures: vec![signature],
            ..suspicious.clone()
        };
        let trace = score_static(&result, HOST);
        assert_eq!(trace.verdict, Verdict::Suspicious);
        assert_eq!(trace.trusted_signature, None);
    }
}

#[test]
fn verdict_accepts_downloads_from_the_host_of_the_script() {
    let result = |hosts: &[&str], severity| StaticRunResult {
        script_findings: vec![script(ScriptRule::DownloadExecute, severity, hosts)],
        ..with_type("text/x-shellscript", BinaryFormat::Other)
    };
    let own = RunContext {
        source_host: Some("get.example.org"),
        ..HOST
    };
    let suspicious = Severity::Suspicious;
    assert_eq!(
        verdict(&result(&["GET.example.org"], suspicious), own).0,
        Verdict::Clean
    );
    for (result, context) in [
        (result(&["get.example.org", "evil.test"], suspicious), own),
        // The script hides the host.
        (result(&[], suspicious), own),
        (result(&["get.example.org"], suspicious), HOST),
    ] {
        assert_eq!(verdict(&result, context).0, Verdict::Suspicious);
    }
    assert_eq!(
        verdict(&result(&["get.example.org"], Severity::Malicious), own).0,
        Verdict::Malicious
    );
}

fn unpacked() -> UnpackedFile {
    UnpackedFile {
        path: "bin/tool".to_owned(),
        size: 10,
        sha256: "a".repeat(64),
        depth: 1,
        unpacker: "7z".to_owned(),
        packed: false,
    }
}

#[test]
fn report_has_all_guest_fields_in_the_shared_type() {
    let result = StaticRunResult {
        unpacked: vec![unpacked()],
        yara_hits: vec![yara(Severity::Malicious)],
        clamav_hits: vec!["Eicar-Test-Signature".to_owned()],
        capa: Some(CapaResult {
            capabilities: vec![Capability {
                name: "x".repeat(300),
                namespace: None,
                attack: vec!["T1059".to_owned()],
            }],
        }),
        floss: Some(FlossResult {
            decoded_strings: vec!["é".repeat(300)],
            ..FlossResult::default()
        }),
        signatures: vec![trusted_rpm()],
        shellcheck: vec![ShellCheckFinding {
            path: "sample".to_owned(),
            line: 1,
            level: "warning".to_owned(),
            code: 2086,
            message: "quote this".to_owned(),
        }],
        script_findings: vec![script(
            ScriptRule::DownloadExecute,
            Severity::Suspicious,
            &["h"],
        )],
        limits: vec![LimitHit {
            limit: Limit::MaxDepth,
            subject: "a".to_owned(),
        }],
        tool_errors: vec![error("floss")],
        ..elf()
    };
    let info = RunInfo {
        image_version: "v1".to_owned(),
        duration: Duration::from_millis(1500),
        notes: vec!["note".to_owned()],
        dynamic: None,
    };
    let report = build_report(&score_static(&result, HOST), Some(&result), &info);
    assert_eq!(report.verdict, Verdict::Malicious);
    assert_eq!(report.rule_verdict, Verdict::Malicious);
    assert_eq!(report.ai_verdict, None);
    assert_eq!(
        report.summary,
        "Malicious: ClamAV detection Eicar-Test-Signature"
    );

    let details: StaticReport = serde_json::from_value(report.details.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&details).unwrap(),
        report.details,
        "the shared type has each field"
    );
    assert_eq!(details.duration_ms, 1500);
    assert_eq!(details.yara[0].severity_hint, "malicious");
    assert_eq!(details.script_findings[0].rule, "download_execute");
    assert_eq!(details.clamav, ["Eicar-Test-Signature"]);
    assert_eq!(details.capa.unwrap().capabilities[0].name.len(), 200);
    assert_eq!(details.floss.unwrap().decoded_strings[0], "é".repeat(200));
}

#[test]
fn report_from_a_hostile_guest_stays_below_the_server_limit() {
    let result = StaticRunResult {
        yara_hits: vec![YaraHit {
            tags: vec!["t".repeat(200); 20_000],
            ..yara(Severity::Malicious)
        }],
        ..elf()
    };
    let report = build_report(
        &score_static(&result, HOST),
        Some(&result),
        &RunInfo::default(),
    );
    assert!(serde_json::to_vec(&report).unwrap().len() < 1024 * 1024);
    assert_eq!(report.verdict, Verdict::Malicious);
    let details: StaticReport = serde_json::from_value(report.details).unwrap();
    assert_eq!(details.reasons[0].rule_id, "yara.community.Miner");
}

#[test]
fn report_for_a_clean_or_failed_run_names_the_reason() {
    let clean = build_report(
        &score_static(&elf(), HOST),
        Some(&elf()),
        &RunInfo::default(),
    );
    assert_eq!(clean.summary, "Clean: no rule matched");
    let trace = failed_run("the guest did not start");
    let failed = build_report(&trace, None, &RunInfo::default());
    assert_eq!(failed.verdict, Verdict::Unknown);
    assert_eq!(trace.reasons[0].rule_id, "run.failed");
    assert_eq!(
        failed.summary,
        "Unknown: the analysis failed: the guest did not start"
    );
}

#[test]
fn verdict_is_not_clean_when_the_script_rules_did_not_finish() {
    let mut result = with_type("text/x-shellscript", BinaryFormat::Other);
    assert_eq!(verdict(&result, HOST).0, Verdict::Clean);
    result.tool_errors = vec![error("scripts")];
    assert_eq!(
        verdict(&result, HOST),
        (Verdict::Unknown, "run.scan_incomplete".to_owned())
    );
}

#[test]
fn verdict_is_clean_only_when_every_check_was_complete() {
    let limit = |limit, subject: &str| LimitHit {
        limit,
        subject: subject.to_owned(),
    };
    let mut incomplete: Vec<StaticRunResult> = ["unblob", "7z", "unpack", "file", "goblin", "new"]
        .into_iter()
        .map(|tool| StaticRunResult {
            tool_errors: vec![error(tool)],
            ..elf()
        })
        .collect();
    incomplete.push(StaticRunResult {
        limits: vec![limit(Limit::ToolTimeout, "unblob")],
        ..elf()
    });
    incomplete.push(StaticRunResult {
        limits: vec![limit(Limit::ResultSize, "result")],
        ..elf()
    });
    for result in incomplete {
        assert_eq!(
            verdict(&result, HOST),
            (Verdict::Unknown, "run.scan_incomplete".to_owned()),
            "{result:?}"
        );
    }
    for tool in ["capa", "floss", "shellcheck", "rpm", "osslsigncode", "gpgv"] {
        let result = StaticRunResult {
            tool_errors: vec![error(tool)],
            ..elf()
        };
        assert_eq!(verdict(&result, HOST).0, Verdict::Clean, "{tool}");
    }
    let missing_rules = RunContext {
        yara_incomplete: true,
        ..HOST
    };
    assert_eq!(verdict(&elf(), missing_rules).0, Verdict::Unknown);
}

#[test]
fn verdict_ignores_a_trusted_signature_when_an_unpack_limit_was_reached() {
    let result = StaticRunResult {
        limits: vec![LimitHit {
            limit: Limit::MaxFiles,
            subject: "sample".to_owned(),
        }],
        signatures: vec![trusted_rpm()],
        ..elf()
    };
    assert_eq!(verdict(&result, HOST).0, Verdict::Suspicious);
}

#[test]
fn verdict_finds_a_packed_program_in_an_archive() {
    let result = StaticRunResult {
        unpacked: vec![UnpackedFile {
            packed: true,
            ..unpacked()
        }],
        ..with_type("application/gzip", BinaryFormat::Other)
    };
    assert_eq!(
        verdict(&result, HOST),
        (Verdict::Suspicious, "elf.packed".to_owned())
    );
}

#[test]
fn report_has_no_control_characters() {
    let result = StaticRunResult {
        script_findings: vec![script(
            ScriptRule::DownloadExecute,
            Severity::Suspicious,
            &["bad\0host"],
        )],
        ..with_type("text/x-shellscript", BinaryFormat::Other)
    };
    let mut trace = score_static(&result, HOST);
    trace.reasons[0].message.push('\0');
    let report = build_report(&trace, Some(&result), &RunInfo::default());
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("\\u0000"), "{json}");
    assert!(json.contains("bad\u{fffd}host"), "{json}");
}

fn dynamic() -> DynamicRunResult {
    DynamicRunResult {
        tracer: Tracer::Bpftrace,
        exit: SampleExit::Code(0),
        ..DynamicRunResult::default()
    }
}

fn persistence(kind: PersistenceKind) -> DynamicRunResult {
    DynamicRunResult {
        persistence: vec![Persistence {
            kind,
            path: "/x".to_owned(),
        }],
        ..dynamic()
    }
}

fn dynamic_verdict(
    result: &StaticRunResult,
    outcome: &DynamicOutcome<'_>,
) -> (Verdict, Option<String>) {
    let trace = score(result, RunContext::default(), outcome);
    let first = trace.reasons.first().map(|reason| reason.rule_id.clone());
    (trace.verdict, first)
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table with all the rules")]
fn dynamic_rules_have_stable_identifiers() {
    let mut with_address = elf();
    with_address.floss = Some(FlossResult {
        decoded_strings: vec!["http://198.51.100.7:8080/x".to_owned()],
        ..FlossResult::default()
    });
    let connect = |address: &str| DynamicRunResult {
        connections: vec![Connection {
            pid: 1,
            address: address.parse().unwrap(),
            port: 8080,
        }],
        ..dynamic()
    };
    let cases = [
        (dynamic(), Verdict::Clean, None),
        (
            DynamicRunResult {
                exit: SampleExit::Code(1),
                ..dynamic()
            },
            Verdict::Clean,
            None,
        ),
        (
            persistence(PersistenceKind::Preload),
            Verdict::Malicious,
            Some("dynamic.preload"),
        ),
        (
            DynamicRunResult {
                encrypted_documents: 10,
                ..dynamic()
            },
            Verdict::Malicious,
            Some("dynamic.encrypts_files"),
        ),
        (
            // A program can compress or encrypt a few files.
            DynamicRunResult {
                encrypted_documents: 9,
                ..dynamic()
            },
            Verdict::Clean,
            None,
        ),
        (
            persistence(PersistenceKind::Cron),
            Verdict::Suspicious,
            Some("dynamic.persistence"),
        ),
        (
            persistence(PersistenceKind::ShellProfile),
            Verdict::Clean,
            None,
        ),
        (
            connect("198.51.100.7"),
            Verdict::Suspicious,
            Some("dynamic.known_address"),
        ),
        // The text of this address is a part of the known address.
        (connect("198.51.100.70"), Verdict::Clean, None),
        (connect("8.51.100.7"), Verdict::Clean, None),
        (
            DynamicRunResult {
                exit: SampleExit::Signal(11),
                ..dynamic()
            },
            Verdict::Suspicious,
            Some("dynamic.stopped_early"),
        ),
        (
            DynamicRunResult {
                exit: SampleExit::TimeLimit,
                ..dynamic()
            },
            Verdict::Unknown,
            Some("dynamic.incomplete"),
        ),
        (
            DynamicRunResult {
                tracer: Tracer::None,
                ..dynamic()
            },
            Verdict::Unknown,
            Some("dynamic.incomplete"),
        ),
        (
            DynamicRunResult {
                limits: vec![LimitHit {
                    limit: Limit::MaxFiles,
                    subject: "scan".to_owned(),
                }],
                ..dynamic()
            },
            Verdict::Unknown,
            Some("dynamic.incomplete"),
        ),
        (
            DynamicRunResult {
                tool_errors: vec![error("scan")],
                ..dynamic()
            },
            Verdict::Unknown,
            Some("dynamic.incomplete"),
        ),
        (
            DynamicRunResult {
                exit: SampleExit::NotStarted("no interpreter".to_owned()),
                ..dynamic()
            },
            Verdict::Unknown,
            Some("dynamic.not_run"),
        ),
    ];
    for (result, verdict, rule) in cases {
        let network = NetworkRecord::default();
        let actual = dynamic_verdict(&with_address, &DynamicOutcome::Ran(&result, &network));
        assert_eq!(actual, (verdict, rule.map(str::to_owned)), "{result:?}");
    }
}

#[test]
fn dynamic_run_that_is_missing_or_cut_is_never_clean() {
    assert_eq!(
        dynamic_verdict(&elf(), &DynamicOutcome::NotRun("no isolation".to_owned())),
        (Verdict::Unknown, Some("dynamic.not_run".to_owned()))
    );
    assert_eq!(
        dynamic_verdict(&elf(), &DynamicOutcome::Stopped("no result".to_owned())),
        (
            Verdict::Suspicious,
            Some("dynamic.stopped_early".to_owned())
        )
    );
    assert_eq!(
        dynamic_verdict(&elf(), &DynamicOutcome::NotNeeded).0,
        Verdict::Clean
    );
    // `strace` failed, but `bpftrace` recorded the run.
    let result = DynamicRunResult {
        tracer: Tracer::Strace,
        tool_errors: vec![error("bpftrace")],
        ..dynamic()
    };
    let network = NetworkRecord::default();
    assert_eq!(
        dynamic_verdict(&elf(), &DynamicOutcome::Ran(&result, &network)).0,
        Verdict::Clean
    );
    let network = NetworkRecord {
        limits: vec![ReportLimit {
            limit: "capture_bytes".to_owned(),
            subject: "network.pcap".to_owned(),
        }],
        ..NetworkRecord::default()
    };
    assert_eq!(
        dynamic_verdict(&elf(), &DynamicOutcome::Ran(&dynamic(), &network)),
        (Verdict::Unknown, Some("dynamic.incomplete".to_owned()))
    );
}

#[test]
fn dynamic_rules_obey_a_trusted_signature() {
    let mut package = with_type("application/x-rpm", BinaryFormat::Other);
    package.unpacked = vec![unpacked()];
    package.signatures = vec![trusted_rpm()];
    let network = NetworkRecord::default();
    for (result, verdict) in [
        (persistence(PersistenceKind::SystemdUnit), Verdict::Clean),
        (persistence(PersistenceKind::Preload), Verdict::Malicious),
    ] {
        let outcome = DynamicOutcome::Ran(&result, &network);
        assert_eq!(dynamic_verdict(&package, &outcome).0, verdict);
    }
    let outcome = DynamicOutcome::NotRun(String::new());
    assert_eq!(dynamic_verdict(&package, &outcome).0, Verdict::Unknown);
}

#[test]
fn dynamic_report_fits_with_the_static_report() {
    let mut result = persistence(PersistenceKind::Cron);
    result.exit = SampleExit::Signal(9);
    for index in 0..20_000 {
        result.processes.push(ProcessEvent {
            pid: index,
            parent_pid: 1,
            uid: 1000,
            argv: vec!["x".repeat(190)],
        });
    }
    let network = NetworkRecord {
        dns_names: vec!["c2.example.com".to_owned(); 1000],
        requests: vec![
            ReportRequest {
                method: "GET".to_owned(),
                url: "u".repeat(2000),
                status: Some(200),
                size: 5,
                sha256: None,
            };
            1000
        ],
        limits: Vec::new(),
    };
    let report = dynamic_report(
        &result,
        &network,
        "7",
        Duration::from_secs(3),
        NetworkProfile::Proxied,
    );
    assert_eq!(report.exit, "signal 9");
    assert_eq!(report.network_profile, "proxied");
    assert_eq!(report.tracer, "bpftrace");
    assert_eq!(report.persistence[0].kind, "cron");
    assert_eq!(report.dns_names[0], "c2.example.com");
    assert!(
        report
            .limits
            .iter()
            .any(|limit| limit.limit == "result_size")
    );

    let info = RunInfo {
        dynamic: Some(report),
        ..RunInfo::default()
    };
    // The report has no space for the second list, also without a dynamic run.
    for (strings, kept) in [(2_000, true), (10_000, false)] {
        let mut large = elf();
        large.floss = Some(FlossResult {
            static_strings: vec!["y".repeat(190); strings],
            ..FlossResult::default()
        });
        let report = build_report(&score_static(&large, HOST), Some(&large), &info);
        assert!(serde_json::to_vec(&report).unwrap().len() < 1000 * 1024);
        let details: StaticReport = serde_json::from_value(report.details).unwrap();
        assert_eq!(details.floss.is_some(), kept, "{strings}");
        assert!(details.file_type.is_some());
        let dynamic = details.dynamic.unwrap();
        assert_ne!(dynamic.processes, []);
        assert_eq!(dynamic.requests.len(), 300);
    }
}
