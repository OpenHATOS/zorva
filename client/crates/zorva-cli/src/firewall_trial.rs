//! Opt-in elevated trial that turns on one Windows Firewall profile with local recovery (issue #64).
//!
//! The administrator runs `zorva-cli firewall-trial enable <profile>` in an elevated console. The
//! trial reads the firewall itself after the service records local and managed consent. The mailbox
//! belongs to the service. It writes a journal, schedules recovery, writes the persistent store and
//! waits for a typed code. The write and the recovery run in this process, so the service keeps its
//! `LocalService` account.
//!
//! Rules that the code enforces:
//! - Only the persistent store is written. The active store is read to verify the result.
//! - Trial data lives under the installed `Program Files\Zorva` folder. A folder that exists is
//!   verified and never changed. A folder that the trial creates gets admin-only access.
//! - Every trial path is checked for links and reparse points before any read or write.
//! - Arming, the write and the applied save run under one lock. Recovery takes the same lock and
//!   retries while it is busy.
//! - PowerShell and icacls run only from fixed absolute paths, with a cleared environment. The
//!   scripts are fixed text. Values go in as environment variables.

use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zorva_core::windows_baseline::FirewallProfile;
use zorva_core::windows_firewall_change::{
    EnableReview, LocalPolicyModify, ProfileFacts, confirmation_code,
};
use zorva_core::windows_firewall_trial::{
    ConfirmRefusal, DateTime, JOURNAL_VERSION, ManagedAcknowledgement, RecoveryAction,
    StartRefusal, StoreValues, SuspensionLedger, TrialJournal, TrialOutcome, TrialState, Utc,
    ZORVA_VALUE, confirm_local, confirm_managed, plan_recovery, plan_start, recovery_due,
};
#[cfg(test)]
use zorva_core::{CheckMode, DeviceId, windows_firewall_change::review};

/// Folder for trial data. It sits in the installed folder, which only administrators may write.
pub(crate) const TRIAL_DIR: &str = r"C:\Program Files\Zorva\firewall-trial";
/// Installed console binary. Scheduled recovery runs this file and no other.
pub(crate) const INSTALLED_BINARY: &str = r"C:\Program Files\Zorva\zorva-cli.exe";
#[cfg(windows)]
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
#[cfg(windows)]
const ICACLS: &str = r"C:\Windows\System32\icacls.exe";
#[cfg(windows)]
const SYSTEM_ROOT: &str = r"C:\Windows";

/// Scheduled task that runs recovery at every start.
pub(crate) const BOOT_TASK: &str = "ZorvaFirewallTrialBoot";
/// Scheduled task that runs recovery at the deadline. It repeats until the trial is final.
pub(crate) const DEADLINE_TASK: &str = "ZorvaFirewallTrialDeadline";
/// Arguments of the scheduled recovery. They are fixed and never come from the console.
pub(crate) const RECOVER_ARGS: [&str; 2] = ["firewall-trial", "recover-due"];

const JOURNAL_FILE: &str = "journal.json";

const LOCK_FILE: &str = "trial.lock";
const LOG_FILE: &str = "trial.log";
/// How long a command waits for the lock before it gives up. The scheduled run then retries.
const LOCK_WAIT: Duration = Duration::from_secs(60);
const LOCK_POLL: Duration = Duration::from_millis(200);
const BUSY: &str =
    "Another firewall trial step is running. Recovery retries on the next scheduled run.";

const NO_PENDING: &str = "No firewall trial is pending.";
const INSIDE_DEADLINE: &str =
    "The trial is still inside its deadline. Recovery runs at the deadline or after a restart.";

/// Returns the profile name that the firewall cmdlets accept. The value is fixed, never typed.
#[must_use]
pub(crate) const fn profile_name(profile: FirewallProfile) -> &'static str {
    match profile {
        FirewallProfile::Domain => "Domain",
        FirewallProfile::Private => "Private",
        FirewallProfile::Public => "Public",
    }
}

/// Returns the code that the administrator types before and after the write.
#[must_use]
pub(crate) fn post_change_code(review: &EnableReview) -> String {
    confirmation_code(&review.digest)
}

/// Builds a review from facts that this process read itself. The local trial is not a Zorva
/// enrolment, so the enrolled flag is false. A manager or another provider shows up as
/// `other_management` and blocks the change.
#[must_use]
#[cfg(test)]
pub(crate) fn local_review(facts: ProfileFacts, now: DateTime<Utc>) -> EnableReview {
    review(
        DeviceId::from_uuid(uuid::Uuid::nil()),
        false,
        CheckMode::Enforce,
        facts,
        now,
    )
}

/// Returns true when the typed profile name and code match the review.
#[must_use]
#[cfg(test)]
pub(crate) fn consent_matches(
    review: &EnableReview,
    typed_profile: &str,
    typed_code: &str,
) -> bool {
    profile_name(review.facts.profile).eq_ignore_ascii_case(typed_profile.trim())
        && post_change_code(review).eq_ignore_ascii_case(typed_code.trim())
}

/// Parses the fixed read script output for one profile. Any value that is missing or unknown is an
/// error, so a review never assumes a value.
///
/// # Errors
///
/// Returns a fixed message when the output is not complete.
pub(crate) fn parse_local_facts(
    profile: FirewallProfile,
    text: &str,
) -> Result<ProfileFacts, String> {
    let unreadable = || "The firewall settings could not be read.".to_owned();
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| unreadable())?;
    let flag = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(unreadable)
    };
    let store = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .and_then(|text| match text.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            })
            .ok_or_else(unreadable)
    };
    let modify = match value.get("modify").and_then(serde_json::Value::as_i64) {
        Some(0) => LocalPolicyModify::Allowed,
        Some(1) => LocalPolicyModify::GroupPolicyOverride,
        Some(2) => LocalPolicyModify::InboundBlocked,
        Some(_) => LocalPolicyModify::Unrecognized,
        None => return Err(unreadable()),
    };
    let rules = value
        .get("rules")
        .and_then(serde_json::Value::as_u64)
        .and_then(|count| u32::try_from(count).ok())
        .ok_or_else(unreadable)?;
    // A domain join or a Group Policy key blocks the change, so both count as group policy.
    let group_policy = flag("gpo")? || flag("domain")?;
    Ok(ProfileFacts {
        profile,
        active_enabled: Some(store("active")?),
        persistent_enabled: Some(store("persistent")?),
        group_policy_controlled: Some(group_policy),
        other_management: Some(flag("enrolled")?),
        is_current_profile: Some(flag("current")?),
        local_policy_modify: Some(modify),
        inbound_allow_rules: Some(rules),
    })
}

/// Checks the admin-only access of a folder. Only the Administrators and SYSTEM SIDs may own it or
/// hold access, and a reparse point is refused. Names are never used, so the check holds on any
/// language.
#[must_use]
pub(crate) fn acl_is_admin_only(reparse: bool, owner: &str, sids: &[String]) -> bool {
    const ADMINS: &str = "S-1-5-32-544";
    const SYSTEM: &str = "S-1-5-18";
    let allowed = |sid: &str| sid == ADMINS || sid == SYSTEM;
    !reparse
        && allowed(owner)
        && sids.iter().any(|sid| sid == SYSTEM)
        && sids.iter().any(|sid| sid == ADMINS)
        && sids.iter().all(|sid| allowed(sid))
}

/// What to do with the trial folder before use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirAction {
    /// The folder is missing. The trial creates it and sets its access.
    Create,
    /// The folder exists. The trial verifies it and changes nothing.
    Verify,
}

/// Chooses the folder action. A folder that the trial did not create is never changed.
#[must_use]
pub(crate) const fn dir_action(exists: bool) -> DirAction {
    if exists {
        DirAction::Verify
    } else {
        DirAction::Create
    }
}

/// Fixed script that reads the two stores of one profile. It changes nothing.
#[must_use]
pub(crate) fn read_values_script(profile: FirewallProfile) -> String {
    let name = profile_name(profile);
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $a = (Get-NetFirewallProfile -Name '{name}' -PolicyStore ActiveStore).Enabled; \
         $p = (Get-NetFirewallProfile -Name '{name}' -PolicyStore PersistentStore).Enabled; \
         [pscustomobject]@{{ active = [string]$a; persistent = [string]$p }} | ConvertTo-Json -Compress"
    )
}

/// Fixed script that reads the facts for a review. It changes nothing.
#[must_use]
pub(crate) fn read_facts_script(profile: FirewallProfile) -> String {
    let name = profile_name(profile);
    let probe = zorva_core::windows_firewall_change::FIREWALL_CONTROL_SCRIPT;
    let mask = profile.profile_bit();
    format!(
        r"
        $evidence = (& {{
            {probe}
        }}) | ConvertFrom-Json
        if ($evidence.error) {{ throw 'Unavailable firewall facts' }}
        $row = $evidence.profiles | Where-Object {{ $_.name -eq '{name}' }}
        [pscustomobject]@{{ active=$row.active; persistent=$row.persistent; gpo=$row.gpo;
          domain=$evidence.domain_joined; enrolled=$evidence.other_management;
          current=(($evidence.current_profile_types -band {mask}) -ne 0);
          modify=$evidence.local_policy_modify; rules=$row.inbound_allow_rules }} | ConvertTo-Json -Compress"
    )
}

/// Fixed script that writes the persistent store of one profile. The active store is never written.
#[must_use]
pub(crate) fn persistent_write_script(profile: FirewallProfile, value: bool) -> String {
    let name = profile_name(profile);
    let flag = if value { "True" } else { "False" };
    format!(
        "$ErrorActionPreference = 'Stop'; Set-NetFirewallProfile -Name '{name}' -Enabled {flag} -PolicyStore PersistentStore"
    )
}

/// Keep the journal armed until the last read completes. Commit the write
/// intent and request the change in the same process, with no intervening probe.
pub(crate) fn guarded_enable_script(profile: FirewallProfile) -> String {
    let read = read_values_script(profile);
    let commit = zorva_core::windows_firewall_change::REPLACE_DURABLE;
    let write = persistent_write_script(profile, true);
    format!(
        r"
        $ErrorActionPreference = 'Stop'
        $values = (& {{ {read} }}) | ConvertFrom-Json
        if ($values.active -ne 'False' -or $values.persistent -ne 'False') {{ throw 'Firewall changed' }}
        {commit}
        if ([DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($env:ZORVA_TRIAL_END)) {{ throw 'Approval expired' }}
        {write}"
    )
}

/// Fixed script that registers the boot and deadline recovery tasks. The binary and the deadline
/// come in as environment variables. The principal is the SYSTEM SID, so no account name is used.
/// Both tasks repeat for one hour, so a busy lock or a failed run retries.
#[must_use]
pub(crate) fn schedule_script() -> String {
    let args = RECOVER_ARGS.join(" ");
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $at = [DateTimeOffset]::Parse($env:ZORVA_TRIAL_DEADLINE, [Globalization.CultureInfo]::InvariantCulture).LocalDateTime; \
         $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest; \
         $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew; \
         $action = New-ScheduledTaskAction -Execute $env:ZORVA_TRIAL_BINARY -Argument '{args}'; \
         $deadline = New-ScheduledTaskTrigger -Once -At $at; \
         $deadline.Repetition = (New-ScheduledTaskTrigger -Once -At $at -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Hours 1)).Repetition; \
         $deadline.StartBoundary = ([DateTimeOffset]::Parse($env:ZORVA_TRIAL_DEADLINE, [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime.AddSeconds(1).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); \
         $boot = New-ScheduledTaskTrigger -AtStartup; \
         $boot.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Hours 1)).Repetition; \
         Register-ScheduledTask -TaskName '{BOOT_TASK}' -Action $action -Trigger $boot -Principal $principal -Settings $settings -Force | Out-Null; \
         Register-ScheduledTask -TaskName '{DEADLINE_TASK}' -Action $action -Trigger $deadline -Principal $principal -Settings $settings -Force | Out-Null"
    )
}

/// Fixed script that removes the recovery tasks. A missing task is not an error.
#[must_use]
pub(crate) fn unschedule_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; Get-ScheduledTask -TaskPath '\\' | Where-Object {{ $_.TaskName -in @('{BOOT_TASK}', '{DEADLINE_TASK}') }} | Unregister-ScheduledTask -Confirm:$false -ErrorAction Stop"
    )
}

/// Fixed script that reports the owner, the access SIDs and the reparse flag of the trial folder.
/// It reads the folder path from an environment variable and changes nothing.
#[must_use]
pub(crate) const fn verify_dir_script() -> &'static str {
    "$ErrorActionPreference = 'Stop'; \
     $item = Get-Item -LiteralPath $env:ZORVA_TRIAL_DIR -Force; \
     $acl = Get-Acl -LiteralPath $env:ZORVA_TRIAL_DIR; \
     $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; \
     foreach ($ace in $acl.Access) { if ($ace.AccessControlType -ne 'Allow' -or $ace.FileSystemRights -ne 'FullControl' -or [int]$ace.InheritanceFlags -ne 3 -or [int]$ace.PropagationFlags -ne 0) { throw 'Trial access is incomplete' } }; \
     $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }); \
     [pscustomobject]@{ reparse = [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint); owner = $owner; sids = $sids } | ConvertTo-Json -Compress"
}

/// Returns true when a file system entry is a reparse point.
#[cfg(windows)]
fn is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Returns true when a file system entry is a symbolic link.
#[cfg(not(windows))]
fn is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Refuses a path that is a link or a reparse point. A missing path is allowed. The check does not
/// follow the link.
///
/// # Errors
///
/// Returns a fixed message when the path is a link or cannot be inspected.
pub(crate) fn refuse_reparse(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_link_or_reparse(&meta) => Err(
            "A firewall trial path is a link or a reparse point. Nothing was changed.".to_owned(),
        ),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "A firewall trial path could not be inspected: {err}"
        )),
    }
}

/// Machine operations of the trial. Windows implements them with the fixed scripts above. Tests use
/// a fake host.
pub(crate) trait TrialHost {
    /// Identifier of the current boot.
    fn boot_id(&self) -> Result<String, String>;
    /// Reads the active and persistent values of the profile.
    fn read_values(&self, profile: FirewallProfile) -> Result<StoreValues, String>;
    /// Reads the facts that a review needs.
    fn read_facts(&self, profile: FirewallProfile) -> Result<ProfileFacts, String>;
    fn recovery_facts(&self, profile: FirewallProfile) -> Result<ProfileFacts, String> {
        self.read_facts(profile)
    }
    /// Writes the persistent store. The active store is never written.
    fn write_persistent(&self, profile: FirewallProfile, value: bool) -> Result<(), String>;
    fn enable(
        &self,
        dir: &TrialDir,
        writing: &TrialJournal,
        end: DateTime<Utc>,
    ) -> Result<(), String>;
    /// Registers the boot and deadline recovery tasks.
    fn schedule_recovery(&self, deadline: DateTime<Utc>) -> Result<(), String>;
    /// Removes the recovery tasks. A missing task is not an error.
    fn unschedule_recovery(&self) -> Result<(), String>;
    /// Verifies the trial folder. It creates the folder and sets its access only when it is missing.
    fn secure_dir(&self, dir: &Path) -> Result<(), String>;
}

/// Trial folder: its journal, ledger, lock and log.
pub(crate) struct TrialDir {
    root: PathBuf,
    lock_wait: Duration,
}

impl TrialDir {
    /// Creates a handle for a trial folder. It does not touch the disk.
    #[must_use]
    pub(crate) const fn new(root: PathBuf) -> Self {
        Self {
            root,
            lock_wait: LOCK_WAIT,
        }
    }

    #[cfg(test)]
    fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Refuses a link or a reparse point at the folder or at any trial file. Every public entry point
    /// runs this before its first read or write.
    ///
    /// # Errors
    ///
    /// Returns a fixed message when a trial path is a link or a reparse point.
    pub(crate) fn check_plain(&self) -> Result<(), String> {
        refuse_reparse(&self.root)?;
        for name in [JOURNAL_FILE, LOCK_FILE, LOG_FILE, "journal.tmp"] {
            refuse_reparse(&self.file(name))?;
        }
        Ok(())
    }

    /// Checks the paths and verifies the folder through the host. The folder is not changed here
    /// unless the host created it.
    ///
    /// # Errors
    ///
    /// Returns a fixed message when the folder fails a check.
    pub(crate) fn prepare(&self, host: &dyn TrialHost) -> Result<(), String> {
        self.check_plain()?;
        host.secure_dir(&self.root)
    }

    fn load_journal(&self) -> Result<Option<TrialJournal>, String> {
        let Some(bytes) = read_optional(&self.file(JOURNAL_FILE))? else {
            return Ok(None);
        };
        let journal: TrialJournal = serde_json::from_slice(&bytes)
            .map_err(|_| "The firewall trial journal is damaged.".to_owned())?;
        if journal.version != JOURNAL_VERSION {
            return Err("The firewall trial journal has an unsupported version.".to_owned());
        }
        Ok(Some(journal))
    }

    fn save_journal(&self, journal: &TrialJournal) -> Result<(), String> {
        self.commit(journal, None)
    }

    fn commit(
        &self,
        journal: &TrialJournal,
        deadline: Option<DateTime<Utc>>,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(journal).map_err(|err| err.to_string())?;
        write_atomically(&self.file(JOURNAL_FILE), &bytes, deadline)
    }

    fn load_ledger(&self) -> Result<SuspensionLedger, String> {
        Ok(self
            .load_journal()?
            .map_or_else(SuspensionLedger::default, |journal| journal.ledger))
    }

    /// Appends one event line. It never holds a typed code or a secret.
    fn log(&self, event: &str) -> Result<(), String> {
        let path = self.file(LOG_FILE);
        refuse_reparse(&path)?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| format!("The firewall trial log could not be written: {err}"))?;
        writeln!(file, "{} {event}", Utc::now().to_rfc3339())
            .map_err(|err| format!("The firewall trial log could not be written: {err}"))
    }

    /// Runs `step` while holding the one trial lock. The lock belongs to the open file, so the
    /// operating system releases it when a process stops. No lock is ever removed by age. A busy
    /// lock is retried for `lock_wait`, and then the call returns [`BUSY`].
    fn with_lock<T>(&self, step: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let path = self.file(LOCK_FILE);
        refuse_reparse(&path)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| format!("The firewall trial lock could not be opened: {err}"))?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if started.elapsed() >= self.lock_wait {
                        return Err(BUSY.to_owned());
                    }
                    std::thread::sleep(LOCK_POLL);
                }
                Err(std::fs::TryLockError::Error(err)) => {
                    return Err(format!("The firewall trial lock could not be taken: {err}"));
                }
            }
        }
        let result = step();
        let _ = file.unlock();
        result
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("The firewall trial file could not be read: {err}")),
    }
}

fn stage_record(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let tmp = path.with_extension("tmp");
    refuse_reparse(&tmp)?;
    let mut file = std::fs::File::create(&tmp)
        .map_err(|err| format!("The firewall trial file could not be written: {err}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("The firewall trial file could not be written: {err}"))?;
    drop(file);
    Ok(tmp)
}

/// Writes a file through a temporary file, so a crash never leaves a half-written file.
fn write_atomically(
    path: &Path,
    bytes: &[u8],
    _deadline: Option<DateTime<Utc>>,
) -> Result<(), String> {
    let tmp = stage_record(path, bytes)?;
    #[cfg(windows)]
    if path.parent() == Some(Path::new(TRIAL_DIR)) {
        let src = tmp.to_string_lossy();
        let dst = path.to_string_lossy();
        let deadline = _deadline.map(|end| end.to_rfc3339()).unwrap_or_default();
        let result = powershell(
            zorva_core::windows_firewall_change::REPLACE_DURABLE,
            &[
                ("ZORVA_TEMP_PATH", &src),
                ("ZORVA_FINAL_PATH", &dst),
                ("ZORVA_TRIAL_END", &deadline),
            ],
        );
        // Windows can finish the move and lose the response. Verify the entire
        // intended record under the trial lock before deciding to recover.
        if !matches!(result.as_deref(), Ok("committed"))
            && read_optional(path)?.as_deref() != Some(bytes)
        {
            return Err("Windows did not confirm the journal write.".into());
        }
        return Ok(());
    }
    std::fs::rename(&tmp, path)
        .map_err(|err| format!("The firewall trial file could not be replaced: {err}"))
}

fn start_refusal_text(refusal: StartRefusal) -> String {
    match refusal {
        StartRefusal::Suspended => "Firewall trials are suspended after repeated failures. Check \
             the computer, then run `zorva-cli firewall-trial clear-suspension`. Nothing was \
             changed."
            .to_owned(),
        StartRefusal::NotReady => {
            "The review is blocked or the check is not in enforce mode. Nothing was changed."
                .to_owned()
        }
        StartRefusal::ManagedNotConnected => {
            "This review does not match the management state. Request a new review.".to_owned()
        }
        StartRefusal::ReviewExpired => "The review expired. Start the trial again.".to_owned(),
        StartRefusal::PreviousNotOff => {
            "The profile is already on, or its two stores disagree. Nothing was changed.".to_owned()
        }
    }
}

fn confirm_refusal_text(refusal: &ConfirmRefusal) -> String {
    match refusal {
        ConfirmRefusal::Late => "The confirmation came after the deadline.".to_owned(),
        ConfirmRefusal::PostChangeMismatch => {
            "The firewall read after the change did not show the new value.".to_owned()
        }
        ConfirmRefusal::CodeMismatch => "The confirmation code did not match.".to_owned(),
        ConfirmRefusal::ManagedNotAcknowledged(reason) => reason.clone(),
    }
}

/// Checks the review against the journal rules before the console asks for consent. It changes
/// nothing.
///
/// # Errors
///
/// Returns a fixed message for a pending trial, a suspension or a refused review.
pub(crate) fn preflight(
    review: &EnableReview,
    dir: &TrialDir,
    now: DateTime<Utc>,
) -> Result<(), String> {
    dir.check_plain()?;
    if dir.load_journal()?.is_some_and(|existing| {
        matches!(
            existing.state,
            TrialState::Armed
                | TrialState::Writing
                | TrialState::Restoring(_)
                | TrialState::Applied
        )
    }) {
        return Err(
            "A firewall trial is pending. Run `zorva-cli firewall-trial recover` first.".to_owned(),
        );
    }
    let ledger = dir.load_ledger()?;
    plan_start(review, &ledger, "", now)
        .map(|_| ())
        .map_err(start_refusal_text)
}

/// Checks the review, writes the armed journal and schedules recovery. Nothing is written to the
/// firewall here. The caller holds the lock.
fn arm(
    review: &EnableReview,
    host: &dyn TrialHost,
    dir: &TrialDir,
    now: DateTime<Utc>,
) -> Result<TrialJournal, String> {
    dir.check_plain()?;
    if dir.load_journal()?.is_some_and(|existing| {
        matches!(
            existing.state,
            TrialState::Armed
                | TrialState::Writing
                | TrialState::Restoring(_)
                | TrialState::Applied
        )
    }) {
        return Err(
            "A firewall trial is pending. Run `zorva-cli firewall-trial recover` first.".to_owned(),
        );
    }
    let ledger = dir.load_ledger()?;
    let boot = host
        .boot_id()
        .map_err(|_| "The boot time could not be read. Nothing was changed.".to_owned())?;
    let mut journal = plan_start(review, &ledger, &boot, now).map_err(start_refusal_text)?;
    let live = host
        .read_facts(journal.profile)
        .map_err(|_| "The firewall setting could not be read. Nothing was changed.".to_owned())?;
    if live != review.facts {
        return Err("The profile changed after the review. Nothing was changed.".to_owned());
    }
    // The journal exists before any task, so a task that runs early finds it.
    dir.save_journal(&journal)?;
    let armed = dir
        .log("armed")
        .and_then(|()| host.schedule_recovery(journal.deadline));
    if let Err(reason) = armed {
        journal.state = TrialState::Recovered;
        dir.save_journal(&journal)?;
        return Err(cleanup_message(
            host,
            format!("Recovery could not be armed, so nothing was changed: {reason}"),
        ));
    }
    Ok(journal)
}

fn cleanup_message(host: &dyn TrialHost, mut outcome: String) -> String {
    if let Err(reason) = host.unschedule_recovery() {
        use std::fmt::Write as _;
        let _ = write!(
            outcome,
            " Task cleanup failed ({reason}). Run zorva-cli firewall-trial recover to retry cleanup."
        );
    }
    outcome
}

/// Writes the persistent store and reads back both stores. The active store is the resulting policy,
/// so the trial counts as written only when it shows the Zorva value.
fn write_and_verify(
    host: &dyn TrialHost,
    dir: &TrialDir,
    journal: &TrialJournal,
    end: DateTime<Utc>,
) -> Result<(), String> {
    let mut writing = journal.clone();
    writing.state = TrialState::Writing;
    host.enable(dir, &writing, end)?;
    let values = host.read_values(journal.profile)?;
    if values == ZORVA_VALUE {
        Ok(())
    } else {
        Err("the effective firewall setting did not change".to_owned())
    }
}

/// Marks the journal applied. The caller holds the lock.
fn mark_applied(dir: &TrialDir, armed: &TrialJournal) -> Result<TrialJournal, String> {
    let mut applied = armed.clone();
    applied.state = TrialState::Applied;
    dir.save_journal(&applied)?;
    dir.log("applied")?;
    Ok(applied)
}

/// Runs one trial: arm, write, then wait for the typed code. `wait_for_code` receives the code that
/// the administrator must type and the time left until the deadline. It returns the typed line, or
/// `None` when nothing was typed in time.
///
/// # Errors
///
/// Returns a fixed message when the trial did not confirm. The message names the recovery result.
#[cfg(test)]
pub(crate) fn execute(
    review: &EnableReview,
    host: &dyn TrialHost,
    dir: &TrialDir,
    clock: &dyn Fn() -> DateTime<Utc>,
    wait_for_code: impl FnOnce(&str, Duration) -> Option<String>,
) -> Result<String, String> {
    execute_with_manager(
        review,
        host,
        dir,
        clock,
        wait_for_code,
        &zorva_core::windows_firewall_trial::NotConnected,
    )
}

pub(crate) fn execute_with_manager(
    review: &EnableReview,
    host: &dyn TrialHost,
    dir: &TrialDir,
    clock: &dyn Fn() -> DateTime<Utc>,
    wait_for_code: impl FnOnce(&str, Duration) -> Option<String>,
    manager: &dyn ManagedAcknowledgement,
) -> Result<String, String> {
    dir.prepare(host)?;
    // One lock covers arming, the write and the applied save. A timer cannot recover in between.
    let journal = dir.with_lock(|| {
        let armed = arm(review, host, dir, clock())?;
        if host.read_facts(armed.profile).as_ref() != Ok(&review.facts)
            || clock() >= armed.deadline
            || clock() >= review.expires_at
        {
            let mut cancelled = armed;
            cancelled.state = TrialState::Recovered;
            dir.save_journal(&cancelled)?;
            return Err(cleanup_message(
                host,
                "Approval expired or evidence changed. No write was attempted.".to_owned(),
            ));
        }
        let end = armed.deadline.min(review.expires_at);
        if let Err(reason) = write_and_verify(host, dir, &armed, end) {
            if dir.load_journal()?.as_ref() == Some(&armed) {
                let mut cancelled = armed;
                cancelled.state = TrialState::Recovered;
                dir.save_journal(&cancelled)?;
                return Err(cleanup_message(
                    host,
                    format!("No write was attempted. {reason}"),
                ));
            }
            let note = recover_report(host, dir, clock());
            return Err(format!("The firewall write failed: {reason}. {note}"));
        }
        match mark_applied(dir, &armed) {
            Ok(applied) => Ok(applied),
            Err(reason) => {
                let note = recover_report(host, dir, clock());
                Err(format!("{reason} {note}"))
            }
        }
    })?;

    let remaining = (journal.deadline - clock()).to_std().unwrap_or_default();
    let code = post_change_code(review);
    let typed = wait_for_code(&code, remaining);
    // Do not hold the journal lock during a network round trip. The deadline task
    // can still recover when the manager cannot be reached.
    let acknowledgement = if review.enrolled
        && typed
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(&code))
    {
        let post = facts_of(journal.profile, host.read_values(journal.profile).ok());
        confirm_managed(&journal, &post, manager, clock()).map_err(|e| confirm_refusal_text(&e))
    } else {
        Ok(())
    };
    dir.with_lock(|| {
        if dir.load_journal()?.as_ref() != Some(&journal) {
            return Err("The trial already ended or another trial started.".to_owned());
        }
        match acknowledgement.and_then(|()| finish_with_code(host, dir, typed.as_deref(), clock)) {
            Ok(message) => Ok(cleanup_message(host, message)),
            Err(reason) => {
                let note = recover_report(host, dir, clock());
                Err(format!("{reason} {note}"))
            }
        }
    })
}

/// Checks the typed code after the write. It records the result only when the code passes. The
/// caller holds the lock.
fn finish_with_code(
    host: &dyn TrialHost,
    dir: &TrialDir,
    typed: Option<&str>,
    clock: &dyn Fn() -> DateTime<Utc>,
) -> Result<String, String> {
    let mut journal = dir.load_journal()?.ok_or_else(|| NO_PENDING.to_owned())?;
    if journal.state != TrialState::Applied {
        return Err("The trial already ended.".to_owned());
    }
    let code = typed.ok_or_else(|| "No confirmation was typed before the deadline.".to_owned())?;
    let post = facts_of(journal.profile, host.read_values(journal.profile).ok());
    confirm_local(&journal, &post, code, clock())
        .map_err(|refusal| confirm_refusal_text(&refusal))?;
    journal.ledger.record(TrialOutcome::Confirmed);
    journal.state = TrialState::Confirmed;
    dir.commit(&journal, Some(journal.deadline))?;
    let _ = dir.log("confirmed");
    Ok(format!(
        "The Windows Firewall {} profile is on and was confirmed. Zorva will keep it on.",
        profile_name(journal.profile)
    ))
}

/// Builds the facts that the recovery planner uses. It needs only the profile and the two stores.
fn facts_of(profile: FirewallProfile, values: Option<StoreValues>) -> ProfileFacts {
    ProfileFacts {
        profile,
        active_enabled: values.map(|v| v.active),
        persistent_enabled: values.map(|v| v.persistent),
        group_policy_controlled: None,
        other_management: None,
        is_current_profile: None,
        local_policy_modify: None,
        inbound_allow_rules: None,
    }
}

/// Runs forced recovery while the caller holds the lock. It returns text for the administrator.
fn recover_report(host: &dyn TrialHost, dir: &TrialDir, now: DateTime<Utc>) -> String {
    match recover_locked(host, dir, &|| now, true) {
        Ok(message) => message,
        Err(err) => format!("Recovery did not finish: {err}."),
    }
}

#[cfg(test)]
fn recover(
    host: &dyn TrialHost,
    dir: &TrialDir,
    now: DateTime<Utc>,
    force: bool,
) -> Result<String, String> {
    recover_at(host, dir, &|| now, force)
}

/// Reverts an unconfirmed trial when it is due. The scheduled tasks call this, and so does an
/// administrator. Every step is idempotent, and a final journal is never acted on again. A busy
/// lock is retried until `lock_wait` passes, so the scheduled run tries again.
///
/// # Errors
///
/// Returns a fixed message when a path is unsafe, the lock stays busy, or a file cannot be written.
pub(crate) fn recover_at(
    host: &dyn TrialHost,
    dir: &TrialDir,
    clock: &dyn Fn() -> DateTime<Utc>,
    force: bool,
) -> Result<String, String> {
    dir.check_plain()?;
    if !dir.root.exists() {
        // Never remove tasks outside the trial lock.
        return Ok(NO_PENDING.to_owned());
    }
    dir.prepare(host)?;
    dir.with_lock(|| recover_locked(host, dir, clock, force))
}

/// Recovery body. The caller holds the lock.
fn recover_locked(
    host: &dyn TrialHost,
    dir: &TrialDir,
    clock: &dyn Fn() -> DateTime<Utc>,
    force: bool,
) -> Result<String, String> {
    // An unreadable boot time counts as a new boot. Recovery then runs.
    let boot = host.boot_id().unwrap_or_default();
    let Some(mut journal) = dir.load_journal()? else {
        host.unschedule_recovery()?;
        return Ok(NO_PENDING.to_owned());
    };
    if !matches!(
        journal.state,
        TrialState::Armed | TrialState::Writing | TrialState::Restoring(_) | TrialState::Applied
    ) {
        host.unschedule_recovery()?;
        return Ok(NO_PENDING.to_owned());
    }
    if !force && !recovery_due(&journal, clock(), &boot) {
        return Ok(INSIDE_DEADLINE.to_owned());
    }
    let profile = journal.profile;
    let current = host
        .recovery_facts(profile)
        .unwrap_or_else(|_| facts_of(profile, None));
    let (state, message) = match plan_recovery(&journal, &current) {
        RecoveryAction::RestorePrevious
            if current.group_policy_controlled != Some(false)
                || current.other_management != Some(false) =>
        {
            (
                TrialState::NeedsAdmin,
                "Another policy may control this profile. Check it locally.".to_owned(),
            )
        }
        RecoveryAction::RestorePrevious => {
            journal.state = TrialState::Restoring(StoreValues {
                active: current.active_enabled.ok_or("Missing active setting")?,
                persistent: current
                    .persistent_enabled
                    .ok_or("Missing persistent setting")?,
            });
            dir.save_journal(&journal)?;
            let latest = host.recovery_facts(profile)?;
            if latest.group_policy_controlled != Some(false)
                || latest.other_management != Some(false)
                || plan_recovery(&journal, &latest) != RecoveryAction::RestorePrevious
            {
                return Err("The firewall changed during recovery. No write was made. Check the profile and retry recovery.".into());
            }
            let restored = host
                .write_persistent(profile, journal.previous.persistent)
                .and_then(|()| host.read_values(profile));
            match restored {
                Ok(values) if values == journal.previous => (
                    TrialState::Recovered,
                    format!(
                        "Zorva turned the {} profile back to its previous value.",
                        profile_name(profile)
                    ),
                ),
                Ok(_) => (
                    TrialState::NeedsAdmin,
                    format!(
                        "Zorva wrote the previous value, but the {} profile did not read back as \
                         expected. Check it with Get-NetFirewallProfile.",
                        profile_name(profile)
                    ),
                ),
                Err(reason) => (
                    TrialState::NeedsAdmin,
                    format!("Zorva could not restore the profile: {reason}."),
                ),
            }
        }
        RecoveryAction::AlreadyPrevious => (
            TrialState::Recovered,
            "The profile already had its previous value. Nothing was written.".to_owned(),
        ),
        RecoveryAction::PreserveExternal => (
            TrialState::Recovered,
            "The profile was changed after the trial by someone else. Zorva kept that change and \
             wrote nothing."
                .to_owned(),
        ),
        RecoveryAction::ManualRequired(reason) => (
            TrialState::NeedsAdmin,
            format!("Zorva could not verify the profile: {reason}. Check it by hand."),
        ),
    };
    if state == TrialState::NeedsAdmin {
        let _ = dir.log("recovery needs administrator attention, retry pending");
        return Err(message);
    }
    journal.ledger.record(TrialOutcome::Failed);
    journal.state = state;
    dir.save_journal(&journal)?;
    let _ = dir.log("recovered");
    Ok(cleanup_message(host, message))
}

/// Clears the suspension after repeated failed trials. An administrator runs this after checking the
/// computer.
///
/// # Errors
///
/// Returns a fixed message when a path is unsafe, the lock stays busy, or the ledger cannot be written.
pub(crate) fn clear_suspension(dir: &TrialDir) -> Result<String, String> {
    dir.check_plain()?;
    if !dir.root.exists() {
        return Ok("The firewall trial suspension was cleared.".to_owned());
    }
    dir.with_lock(|| {
        if let Some(mut journal) = dir.load_journal()? {
            if !matches!(journal.state, TrialState::Confirmed | TrialState::Recovered) {
                return Err("A trial is pending. Finish it before clearing suspension.".into());
            }
            if !journal.ledger.suspended {
                return Ok("Trials are not suspended.".to_owned());
            }
            journal.ledger.clear();
            dir.save_journal(&journal)?;
        }
        let _ = dir.log("suspension cleared");
        Ok("The firewall trial suspension was cleared.".to_owned())
    })
}

#[cfg(windows)]
pub(crate) struct Manager<'a> {
    pub mailbox: &'a Path,
    pub approval: &'a str,
    pub review: &'a EnableReview,
}

#[cfg(windows)]
impl ManagedAcknowledgement for Manager<'_> {
    fn acknowledge(
        &self,
        journal: &TrialJournal,
        _post: &ProfileFacts,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        eprintln!("Waiting for a signed response from the management server.");
        let remaining = (journal.deadline - now).to_std().unwrap_or_default();
        if self.review.digest == journal.review_digest
            && tokio::runtime::Handle::current().block_on(crate::windows_firewall::confirm_trial(
                self.mailbox,
                self.review,
                self.approval,
                remaining,
            ))
        {
            Ok(())
        } else {
            Err("The manager did not acknowledge the trial.".into())
        }
    }
}

/// Windows implementation. Every command runs an absolute executable with a cleared environment.
#[cfg(windows)]
pub(crate) struct WindowsHost;

#[cfg(windows)]
fn bounded_output(command: &mut std::process::Command) -> Result<std::process::Output, String> {
    use std::process::Stdio;
    // These fixed scripts return only a small status or one profile. Discard diagnostics.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| err.to_string())?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().map_err(|err| err.to_string()),
            Ok(None) if start.elapsed() < Duration::from_secs(45) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            _ => {
                let _ = child.kill();
                // Closing the Windows process handle does not wait for pending I/O.
                return Err("Windows command timed out or stopped responding.".into());
            }
        }
    }
}

#[cfg(windows)]
fn powershell(script: &str, env: &[(&str, &str)]) -> Result<String, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let output = bounded_output(
        std::process::Command::new(POWERSHELL)
            .env_clear()
            .env("SystemRoot", SYSTEM_ROOT)
            .env("WINDIR", SYSTEM_ROOT)
            .env("ProgramFiles", r"C:\Program Files")
            .env("TEMP", r"C:\Windows\Temp")
            .env("TMP", r"C:\Windows\Temp")
            .env("Path", r"C:\Windows\System32;C:\Windows")
            .env(
                "PSModulePath",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
            )
            .envs(env.iter().copied())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded.as_str(),
            ]),
    )?;
    if !output.status.success() {
        return Err("A Windows command failed.".to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(windows)]
fn icacls(args: &[&str]) -> Result<(), String> {
    let output = bounded_output(
        std::process::Command::new(ICACLS)
            .env_clear()
            .env("SystemRoot", SYSTEM_ROOT)
            .env("WINDIR", SYSTEM_ROOT)
            .env("ProgramFiles", r"C:\Program Files")
            .env("TEMP", r"C:\Windows\Temp")
            .env("TMP", r"C:\Windows\Temp")
            .env("Path", r"C:\Windows\System32;C:\Windows")
            .env(
                "PSModulePath",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
            )
            .args(args),
    )?;
    if output.status.success() {
        Ok(())
    } else {
        Err("The trial folder access could not be set.".to_owned())
    }
}

#[cfg(windows)]
fn parse_values(text: &str) -> Result<StoreValues, String> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| "The firewall setting could not be read.".to_owned())?;
    let store = |key: &str| match value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(|text| text.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err("The firewall setting could not be read.".to_owned()),
    };
    Ok(StoreValues {
        active: store("active")?,
        persistent: store("persistent")?,
    })
}

#[cfg(windows)]
impl TrialHost for WindowsHost {
    fn boot_id(&self) -> Result<String, String> {
        powershell(
            "(Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)",
            &[],
        )
    }

    fn read_values(&self, profile: FirewallProfile) -> Result<StoreValues, String> {
        parse_values(&powershell(&read_values_script(profile), &[])?)
    }

    fn read_facts(&self, profile: FirewallProfile) -> Result<ProfileFacts, String> {
        let text = powershell(&read_facts_script(profile), &[])?;
        parse_local_facts(profile, &text)
    }

    fn recovery_facts(&self, profile: FirewallProfile) -> Result<ProfileFacts, String> {
        let script = format!("$ZorvaRecoveryOnly = $true; {}", read_facts_script(profile));
        let mut facts = parse_local_facts(profile, &powershell(&script, &[])?)?;
        facts.inbound_allow_rules = None;
        Ok(facts)
    }

    fn enable(
        &self,
        dir: &TrialDir,
        writing: &TrialJournal,
        end: DateTime<Utc>,
    ) -> Result<(), String> {
        let path = dir.file(JOURNAL_FILE);
        let bytes = serde_json::to_vec_pretty(writing).map_err(|err| err.to_string())?;
        let tmp = stage_record(&path, &bytes)?;
        let script = guarded_enable_script(writing.profile);
        let output = powershell(
            &script,
            &[
                ("ZORVA_TEMP_PATH", &tmp.to_string_lossy()),
                ("ZORVA_FINAL_PATH", &path.to_string_lossy()),
                ("ZORVA_TRIAL_END", &end.to_rfc3339()),
            ],
        )?;
        if output != "committed" {
            return Err("Windows did not acknowledge the firewall write.".into());
        }
        Ok(())
    }

    fn write_persistent(&self, profile: FirewallProfile, value: bool) -> Result<(), String> {
        powershell(&persistent_write_script(profile, value), &[]).map(|_| ())
    }

    fn schedule_recovery(&self, deadline: DateTime<Utc>) -> Result<(), String> {
        // The tasks run only the installed binary. It must exist and must not be a link.
        let binary = Path::new(INSTALLED_BINARY);
        if !std::env::current_exe()
            .is_ok_and(|p| p.as_os_str().eq_ignore_ascii_case(binary.as_os_str()))
        {
            return Err("Start the installed Zorva CLI to enable a firewall trial.".into());
        }
        refuse_reparse(binary)?;
        match std::fs::symlink_metadata(binary) {
            Ok(meta) if meta.is_file() => {}
            _ => return Err("The installed zorva-cli.exe was not found.".to_owned()),
        }
        let deadline_text = deadline.to_rfc3339();
        powershell(
            &schedule_script(),
            &[
                ("ZORVA_TRIAL_BINARY", INSTALLED_BINARY),
                ("ZORVA_TRIAL_DEADLINE", &deadline_text),
            ],
        )
        .map(|_| ())
    }

    fn unschedule_recovery(&self) -> Result<(), String> {
        powershell(&unschedule_script(), &[]).map(|_| ())
    }

    fn secure_dir(&self, dir: &Path) -> Result<(), String> {
        // Only the fixed folder is ever used, so a caller cannot point the trial elsewhere.
        refuse_reparse(Path::new(r"C:\Program Files\Zorva"))?;
        if dir != Path::new(TRIAL_DIR) {
            return Err("The firewall trial folder is not the installed folder.".to_owned());
        }
        let existed = match std::fs::symlink_metadata(dir) {
            Ok(_) => true,
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "The firewall trial folder could not be inspected: {err}"
                ));
            }
        };
        if dir_action(existed) == DirAction::Create {
            // Create only under the installed folder. That folder must exist and must not be a link.
            let parent = dir
                .parent()
                .ok_or_else(|| "The installed folder is missing.".to_owned())?;
            refuse_reparse(parent)?;
            if !parent.is_dir() {
                return Err("The installed Zorva folder is missing. Reinstall Zorva.".to_owned());
            }
            std::fs::create_dir(dir)
                .map_err(|err| format!("The firewall trial folder could not be created: {err}"))?;
            let path = dir.to_string_lossy().into_owned();
            let setup = icacls(&[path.as_str(), "/setowner", "*S-1-5-32-544"]).and_then(|()| {
                icacls(&[
                    path.as_str(),
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-32-544:(OI)(CI)F",
                    "*S-1-5-18:(OI)(CI)F",
                ])
            });
            if let Err(reason) = setup {
                // Remove only the empty directory created by this invocation.
                std::fs::remove_dir(dir).map_err(|err| {
                    format!("{reason} Check the trial folder permissions. Cleanup failed ({err}).")
                })?;
                return Err(reason);
            }
        }
        // An existing folder is only verified. Its owner and access are never changed here.
        let text = powershell(verify_dir_script(), &[("ZORVA_TRIAL_DIR", TRIAL_DIR)])?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| "The firewall trial folder could not be checked.".to_owned())?;
        let reparse = value
            .get("reparse")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let owner = value
            .get("owner")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let sids: Vec<String> = value
            .get("sids")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if acl_is_admin_only(reparse, owner, &sids) {
            Ok(())
        } else {
            Err("The firewall trial folder is not limited to administrators and SYSTEM.".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn start_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-16T10:00:00Z")
            .expect("time")
            .with_timezone(&Utc)
    }

    fn off_facts(profile: FirewallProfile) -> ProfileFacts {
        ProfileFacts {
            profile,
            active_enabled: Some(false),
            persistent_enabled: Some(false),
            group_policy_controlled: Some(false),
            other_management: Some(false),
            is_current_profile: Some(true),
            local_policy_modify: Some(LocalPolicyModify::Allowed),
            inbound_allow_rules: Some(2),
        }
    }

    fn off_review(profile: FirewallProfile, now: DateTime<Utc>) -> EnableReview {
        local_review(off_facts(profile), now)
    }

    /// Fake machine. Each test sets its values, and every persistent write is counted.
    struct FakeHost {
        state: RefCell<FakeState>,
    }

    #[expect(
        clippy::struct_excessive_bools,
        reason = "a fake machine has several independent switches"
    )]
    struct FakeState {
        active: bool,
        persistent: bool,
        readable: bool,
        boot: String,
        boot_readable: bool,
        scheduled: bool,
        fail_schedule: bool,
        fail_cleanup: bool,
        fail_next_write: bool,
        /// When false, a persistent write does not change the active store. This models a write
        /// that the resulting policy does not show.
        effective_follows: bool,
        writes: u32,
    }

    impl FakeHost {
        fn off() -> Self {
            Self {
                state: RefCell::new(FakeState {
                    active: false,
                    persistent: false,
                    readable: true,
                    boot: "boot-1".to_owned(),
                    boot_readable: true,
                    scheduled: false,
                    fail_schedule: false,
                    fail_cleanup: false,
                    fail_next_write: false,
                    effective_follows: true,
                    writes: 0,
                }),
            }
        }

        fn set(&self, active: bool, persistent: bool) {
            let mut s = self.state.borrow_mut();
            s.active = active;
            s.persistent = persistent;
        }

        fn writes(&self) -> u32 {
            self.state.borrow().writes
        }
    }

    impl TrialHost for FakeHost {
        fn boot_id(&self) -> Result<String, String> {
            let s = self.state.borrow();
            if s.boot_readable {
                Ok(s.boot.clone())
            } else {
                Err("no boot".to_owned())
            }
        }
        fn read_values(&self, _: FirewallProfile) -> Result<StoreValues, String> {
            let s = self.state.borrow();
            if s.readable {
                Ok(StoreValues {
                    active: s.active,
                    persistent: s.persistent,
                })
            } else {
                Err("unreadable".to_owned())
            }
        }
        fn read_facts(&self, profile: FirewallProfile) -> Result<ProfileFacts, String> {
            let values = self.read_values(profile)?;
            Ok(ProfileFacts {
                active_enabled: Some(values.active),
                persistent_enabled: Some(values.persistent),
                ..off_facts(profile)
            })
        }
        fn enable(
            &self,
            dir: &TrialDir,
            writing: &TrialJournal,
            _: DateTime<Utc>,
        ) -> Result<(), String> {
            dir.save_journal(writing)?;
            self.write_persistent(writing.profile, true)
        }
        fn write_persistent(&self, _: FirewallProfile, value: bool) -> Result<(), String> {
            let mut s = self.state.borrow_mut();
            s.writes += 1;
            if s.fail_next_write {
                s.fail_next_write = false;
                return Err("persistent write failed".to_owned());
            }
            s.persistent = value;
            if s.effective_follows {
                s.active = value;
            }
            Ok(())
        }
        fn schedule_recovery(&self, _: DateTime<Utc>) -> Result<(), String> {
            let mut s = self.state.borrow_mut();
            if s.fail_schedule {
                return Err("task service refused".to_owned());
            }
            s.scheduled = true;
            Ok(())
        }
        fn unschedule_recovery(&self) -> Result<(), String> {
            if self.state.borrow().fail_cleanup {
                return Err("task busy".into());
            }
            self.state.borrow_mut().scheduled = false;
            Ok(())
        }
        fn secure_dir(&self, _: &Path) -> Result<(), String> {
            Ok(())
        }
    }

    fn scratch(name: &str) -> (tempfile::TempDir, TrialDir) {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join(name);
        std::fs::create_dir_all(&root).expect("dir");
        (temp, TrialDir::new(root))
    }

    /// Arms and writes, then stops as a crashed process would. No confirmation and no recovery run.
    fn crash_after_write(
        host: &FakeHost,
        dir: &TrialDir,
        review: &EnableReview,
        now: DateTime<Utc>,
    ) -> TrialJournal {
        dir.with_lock(|| {
            let armed = arm(review, host, dir, now)?;
            write_and_verify(host, dir, &armed, armed.deadline)?;
            mark_applied(dir, &armed)
        })
        .expect("applied")
    }

    #[test]
    fn managed_trial_recovers_even_with_local_consent_when_contact_is_lost() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("managed");
        let r = review(
            DeviceId::new(),
            true,
            CheckMode::Enforce,
            off_facts(FirewallProfile::Private),
            start_time(),
        );
        let err = execute(&r, &host, &dir, &start_time, |code, _| {
            Some(code.to_owned())
        })
        .unwrap_err();
        assert!(err.contains("acknowledgement"));
        assert!(!host.state.borrow().persistent);
        assert_eq!(
            dir.load_journal().unwrap().unwrap().state,
            TrialState::Recovered
        );
    }

    #[test]
    fn a_confirmed_trial_keeps_the_change_and_removes_the_recovery_tasks() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("confirm");
        let r = off_review(FirewallProfile::Public, start_time());
        let code = post_change_code(&r);

        let message =
            execute(&r, &host, &dir, &|| now.get(), |_, _| Some(code)).expect("confirmed");

        assert!(message.contains("confirmed"), "{message}");
        assert!(host.state.borrow().active);
        assert!(host.state.borrow().persistent);
        assert!(!host.state.borrow().scheduled);
        let journal = dir.load_journal().expect("load").expect("journal");
        assert_eq!(journal.state, TrialState::Confirmed);
        assert_eq!(dir.load_ledger().expect("ledger").consecutive_failures, 0);
    }

    #[test]
    fn cleanup_error_preserves_confirmation_and_pending_clear_is_refused() {
        let host = FakeHost::off();
        host.state.borrow_mut().fail_cleanup = true;
        let (_guard, dir) = scratch("cleanup");
        let r = off_review(FirewallProfile::Public, start_time());
        let result = execute(&r, &host, &dir, &start_time, |code, _| {
            assert!(clear_suspension(&dir).is_err());
            Some(code.to_owned())
        })
        .expect("confirmed");
        assert!(result.contains("confirmed") && result.contains("cleanup failed"));
        assert!(host.state.borrow().active);
        host.state.borrow_mut().fail_cleanup = false;
        recover(&host, &dir, start_time(), true).expect("cleanup");
        assert!(!host.state.borrow().scheduled);
        assert!(host.state.borrow().active);
    }

    #[test]
    fn a_wrong_code_recovers_at_once_and_counts_one_failure() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("wrong");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = execute(&r, &host, &dir, &|| now.get(), |_, _| {
            Some("wrong".to_owned())
        })
        .expect_err("refused");

        assert!(err.contains("did not match"), "{err}");
        assert!(!host.state.borrow().active);
        assert!(!host.state.borrow().persistent);
        assert_eq!(
            dir.load_journal().expect("load").expect("j").state,
            TrialState::Recovered
        );
        assert_eq!(dir.load_ledger().expect("ledger").consecutive_failures, 1);
    }

    #[test]
    fn no_code_before_the_deadline_recovers_the_previous_value() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("silent");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = execute(&r, &host, &dir, &|| now.get(), |_, _| None).expect_err("refused");

        assert!(err.contains("No confirmation"), "{err}");
        assert!(!host.state.borrow().active);
        assert!(!host.state.borrow().persistent);
    }

    #[test]
    fn a_crash_before_the_deadline_waits_for_the_deadline_then_restores() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("crash");
        let r = off_review(FirewallProfile::Public, start_time());
        let journal = crash_after_write(&host, &dir, &r, start_time());

        let inside = start_time() + chrono::Duration::seconds(60);
        assert_eq!(
            recover(&host, &dir, inside, false).expect("not due"),
            INSIDE_DEADLINE
        );
        assert!(host.state.borrow().active, "value kept until the deadline");

        let message = recover(&host, &dir, journal.deadline, false).expect("recovered");
        assert!(message.contains("previous value"), "{message}");
        assert!(!host.state.borrow().active);
        assert!(!host.state.borrow().persistent);
        host.state.borrow_mut().scheduled = true;
        recover(&host, &dir, journal.deadline, false).expect("cleanup retry");
        assert!(!host.state.borrow().scheduled);
        assert_eq!(dir.load_ledger().expect("ledger").consecutive_failures, 1);
    }

    #[test]
    fn armed_only_never_undoes_an_external_change() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("before-write");
        let r = off_review(FirewallProfile::Public, start_time());
        let j = dir
            .with_lock(|| arm(&r, &host, &dir, start_time()))
            .expect("armed");
        host.set(true, true);
        recover(&host, &dir, j.deadline, false).expect("recover");
        assert_eq!(host.writes(), 0);
        assert!(host.state.borrow().persistent);
    }

    #[test]
    fn a_reboot_before_the_deadline_restores_at_once() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("reboot");
        let r = off_review(FirewallProfile::Public, start_time());
        crash_after_write(&host, &dir, &r, start_time());
        host.state.borrow_mut().boot = "boot-2".to_owned();

        let inside = start_time() + chrono::Duration::seconds(10);
        let message = recover(&host, &dir, inside, false).expect("recovered");

        assert!(message.contains("previous value"), "{message}");
        assert!(!host.state.borrow().active);
    }

    #[test]
    fn an_unreadable_boot_time_counts_as_a_reboot_and_recovers() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("noboot");
        let r = off_review(FirewallProfile::Public, start_time());
        crash_after_write(&host, &dir, &r, start_time());
        host.state.borrow_mut().boot_readable = false;

        let message = recover(&host, &dir, start_time(), false).expect("recovered");
        assert!(message.contains("previous value"), "{message}");
        assert!(!host.state.borrow().active);
    }

    #[test]
    fn a_failed_persistent_write_is_recovered_from_the_armed_journal() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        host.state.borrow_mut().fail_next_write = true;
        let (_guard, dir) = scratch("failed-write");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = execute(&r, &host, &dir, &|| now.get(), |_, _| None).expect_err("write failed");

        assert!(err.contains("write failed"), "{err}");
        assert!(!host.state.borrow().active);
        assert!(!host.state.borrow().persistent);
        assert_eq!(
            dir.load_journal().expect("load").expect("j").state,
            TrialState::Recovered
        );
    }

    #[test]
    fn a_write_that_the_resulting_policy_does_not_show_is_recovered() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        host.state.borrow_mut().effective_follows = false;
        let (_guard, dir) = scratch("not-effective");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = execute(&r, &host, &dir, &|| now.get(), |_, _| None).expect_err("not effective");

        assert!(err.contains("did not change"), "{err}");
        assert!(
            !host.state.borrow().active,
            "the resulting policy never turned on"
        );
        assert!(!host.state.borrow().persistent);
    }

    #[test]
    fn a_later_external_edit_is_kept_and_nothing_is_written() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("external");
        let r = off_review(FirewallProfile::Public, start_time());
        let journal = crash_after_write(&host, &dir, &r, start_time());
        host.set(true, false);
        let writes_before = host.writes();

        let message = recover(&host, &dir, journal.deadline, false).expect("recovered");

        assert!(message.contains("someone else"), "{message}");
        assert_eq!(
            host.writes(),
            writes_before,
            "no write for an external edit"
        );
        assert!(host.state.borrow().active);
        assert!(!host.state.borrow().persistent);
    }

    #[test]
    fn an_unreadable_firewall_at_recovery_needs_an_administrator_and_writes_nothing() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("unreadable");
        let r = off_review(FirewallProfile::Public, start_time());
        let writes_at_wait = Cell::new(0);
        // The firewall becomes unreadable after the write and before the code.
        let wait = |_: &str, _: Duration| {
            writes_at_wait.set(host.writes());
            host.state.borrow_mut().readable = false;
            None
        };

        let err = execute(&r, &host, &dir, &|| now.get(), wait).expect_err("refused");

        assert!(err.contains("could not"), "{err}");
        assert_eq!(
            host.writes(),
            writes_at_wait.get(),
            "recovery wrote nothing"
        );
        assert_eq!(
            dir.load_journal().expect("load").expect("j").state,
            TrialState::Applied
        );
        assert!(host.state.borrow().scheduled);
    }

    #[test]
    fn an_unreadable_firewall_before_arming_changes_nothing_and_arms_nothing() {
        let host = FakeHost::off();
        host.state.borrow_mut().readable = false;
        let (_guard, dir) = scratch("unreadable-start");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = dir
            .with_lock(|| arm(&r, &host, &dir, start_time()))
            .expect_err("refused");

        assert!(err.contains("could not be read"), "{err}");
        assert_eq!(host.writes(), 0);
        assert!(dir.load_journal().expect("load").is_none());
    }

    #[test]
    fn a_successful_repeat_starts_again_and_keeps_the_ledger_clean() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("repeat");
        let first = off_review(FirewallProfile::Public, start_time());
        let code = post_change_code(&first);
        execute(&first, &host, &dir, &|| now.get(), |_, _| Some(code)).expect("first");
        host.set(false, false);

        let later = start_time() + chrono::Duration::seconds(600);
        now.set(later);
        let second = off_review(FirewallProfile::Public, later);
        let code = post_change_code(&second);
        execute(&second, &host, &dir, &|| now.get(), |_, _| Some(code)).expect("second");

        assert_eq!(dir.load_ledger().expect("ledger").consecutive_failures, 0);
        assert!(host.state.borrow().active);
    }

    #[test]
    fn two_failed_trials_suspend_new_trials_until_an_administrator_clears_them() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("suspend");
        for attempt in 0..2 {
            let at = start_time() + chrono::Duration::seconds(600 * attempt);
            now.set(at);
            let r = off_review(FirewallProfile::Public, at);
            host.set(false, false);
            execute(&r, &host, &dir, &|| now.get(), |_, _| None).expect_err("failed");
        }
        assert!(dir.load_ledger().expect("ledger").suspended);

        now.set(start_time() + chrono::Duration::seconds(3600));
        host.set(false, false);
        let third = off_review(FirewallProfile::Public, now.get());
        let err = execute(&third, &host, &dir, &|| now.get(), |_, _| None).expect_err("suspended");
        assert!(err.contains("suspended"), "{err}");
        assert!(
            !host.state.borrow().active,
            "suspended trial writes nothing"
        );

        clear_suspension(&dir).expect("cleared");
        let code = post_change_code(&third);
        let fourth = execute(&third, &host, &dir, &|| now.get(), |_, _| Some(code));
        assert!(fourth.is_ok(), "{fourth:?}");
    }

    #[test]
    fn a_pending_trial_refuses_a_second_start() {
        let now = Cell::new(start_time());
        let host = FakeHost::off();
        let (_guard, dir) = scratch("pending");
        let r = off_review(FirewallProfile::Public, start_time());
        crash_after_write(&host, &dir, &r, start_time());

        let err = execute(&r, &host, &dir, &|| now.get(), |_, _| None).expect_err("pending");
        assert!(err.contains("pending"), "{err}");
    }

    #[test]
    fn a_schedule_failure_changes_nothing_and_marks_the_journal_recovered() {
        let host = FakeHost::off();
        host.state.borrow_mut().fail_schedule = true;
        let (_guard, dir) = scratch("schedule");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = dir
            .with_lock(|| arm(&r, &host, &dir, start_time()))
            .expect_err("refused");

        assert!(err.contains("could not be armed"), "{err}");
        assert_eq!(host.writes(), 0);
        assert_eq!(
            dir.load_journal().expect("load").expect("j").state,
            TrialState::Recovered
        );
    }

    #[test]
    fn a_busy_lock_is_retried_and_recovery_succeeds_once_it_is_free() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("lock");
        let dir = dir.with_lock_wait(Duration::from_millis(50));
        let r = off_review(FirewallProfile::Public, start_time());
        let journal = crash_after_write(&host, &dir, &r, start_time());

        // Another holder keeps the lock, as a concurrent step would.
        let holder = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.file(LOCK_FILE))
            .expect("holder");
        holder.try_lock().expect("held");

        let err = recover(&host, &dir, journal.deadline, false).expect_err("busy");
        assert!(err.contains("Another firewall trial step"), "{err}");
        assert_eq!(
            dir.load_journal().expect("load").expect("j").state,
            TrialState::Applied
        );
        assert!(
            host.state.borrow().active,
            "nothing was reverted while busy"
        );

        holder.unlock().expect("release");
        drop(holder);
        let message = recover(&host, &dir, journal.deadline, false).expect("retried and recovered");
        assert!(message.contains("previous value"), "{message}");
        assert!(!host.state.borrow().active);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_a_trial_path_is_refused_before_any_write_or_recovery() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("links");
        let outside = dir.root.join("outside.json");
        std::fs::write(&outside, b"{}").expect("outside");
        std::os::unix::fs::symlink(&outside, dir.file(JOURNAL_FILE)).expect("link");
        let r = off_review(FirewallProfile::Public, start_time());

        let err = dir
            .with_lock(|| arm(&r, &host, &dir, start_time()))
            .expect_err("refused");
        assert!(err.contains("link or a reparse point"), "{err}");
        assert_eq!(host.writes(), 0);
        assert!(recover(&host, &dir, start_time(), true).is_err());
        assert_eq!(host.writes(), 0, "recovery wrote nothing through a link");
    }

    #[test]
    fn the_journal_round_trips_and_a_newer_version_is_refused() {
        let host = FakeHost::off();
        let (_guard, dir) = scratch("journal");
        let r = off_review(FirewallProfile::Public, start_time());
        let journal = dir
            .with_lock(|| arm(&r, &host, &dir, start_time()))
            .expect("armed");
        assert_eq!(dir.load_journal().expect("load"), Some(journal.clone()));

        let mut newer = journal;
        newer.version = JOURNAL_VERSION + 1;
        dir.save_journal(&newer).expect("save");
        assert!(dir.load_journal().is_err());
    }

    #[test]
    fn consent_needs_the_profile_name_and_the_code_for_this_review() {
        let r = off_review(FirewallProfile::Public, start_time());
        let code = post_change_code(&r);
        assert!(consent_matches(&r, "Public", &code));
        assert!(consent_matches(&r, " public ", &code.to_ascii_uppercase()));
        assert!(!consent_matches(&r, "Private", &code));
        assert!(!consent_matches(&r, "Public", "00000000"));
        assert!(!consent_matches(&r, "Public", ""));
    }

    fn fact_json(gpo: bool, domain: bool, enrolled: bool, modify: i64) -> String {
        format!(
            r#"{{"active":"False","persistent":"False","gpo":{gpo},"domain":{domain},"enrolled":{enrolled},"modify":{modify},"rules":3,"current":true}}"#
        )
    }

    #[test]
    fn the_local_read_maps_policy_and_management_to_the_review_facts() {
        let facts = parse_local_facts(FirewallProfile::Public, &fact_json(false, false, false, 0))
            .expect("facts");
        assert_eq!(facts.active_enabled, Some(false));
        assert_eq!(facts.group_policy_controlled, Some(false));
        assert_eq!(facts.local_policy_modify, Some(LocalPolicyModify::Allowed));
        assert_eq!(facts.inbound_allow_rules, Some(3));

        let domain = parse_local_facts(FirewallProfile::Public, &fact_json(false, true, false, 0))
            .expect("facts");
        assert_eq!(
            domain.group_policy_controlled,
            Some(true),
            "a domain join blocks"
        );
        let gpo = parse_local_facts(FirewallProfile::Public, &fact_json(true, false, false, 0))
            .expect("facts");
        assert_eq!(
            gpo.group_policy_controlled,
            Some(true),
            "a Group Policy key blocks"
        );
        let overridden =
            parse_local_facts(FirewallProfile::Public, &fact_json(false, false, false, 1))
                .expect("facts");
        assert_eq!(
            overridden.local_policy_modify,
            Some(LocalPolicyModify::GroupPolicyOverride)
        );
    }

    #[test]
    fn an_incomplete_or_unknown_local_read_is_an_error_not_an_assumption() {
        assert!(parse_local_facts(FirewallProfile::Public, "not json").is_err());
        assert!(parse_local_facts(FirewallProfile::Public, r#"{"active":"False"}"#).is_err());
        let unknown = fact_json(false, false, false, 0).replace("\"False\"", "\"Maybe\"");
        assert!(parse_local_facts(FirewallProfile::Public, &unknown).is_err());
    }

    #[test]
    fn management_that_the_local_read_finds_blocks_the_review_before_consent() {
        let facts = parse_local_facts(FirewallProfile::Public, &fact_json(false, false, true, 0))
            .expect("facts");
        let r = local_review(facts, start_time());
        let (_guard, dir) = scratch("preflight");
        let err = preflight(&r, &dir, start_time()).expect_err("refused");
        assert!(err.contains("blocked"), "{err}");
    }

    #[test]
    fn a_domain_joined_profile_is_blocked_by_the_core_decision() {
        let facts = parse_local_facts(FirewallProfile::Public, &fact_json(false, true, false, 0))
            .expect("facts");
        let r = local_review(facts, start_time());
        assert!(matches!(
            r.outcome,
            zorva_core::windows_firewall_change::ReviewOutcome::Blocked { .. }
        ));
    }

    #[test]
    fn the_only_persistent_write_is_the_persistent_store() {
        let guarded = guarded_enable_script(FirewallProfile::Public);
        let intent = guarded.find("if (-not [Zorva.FileCommit]").expect("commit");
        assert!(guarded.find("$values.active").expect("read") < intent);
        let expiry = guarded.rfind("UtcNow").expect("expiry");
        assert!(intent < expiry && expiry < guarded.find("Set-NetFirewallProfile").expect("write"));
        let script = persistent_write_script(FirewallProfile::Public, true);
        assert!(script.contains("-PolicyStore PersistentStore"));
        assert!(
            !script.contains("ActiveStore"),
            "the active store is never written"
        );
        assert!(script.contains("-Enabled True"));
        let off = persistent_write_script(FirewallProfile::Domain, false);
        assert!(off.contains("-Enabled False") && off.contains("'Domain'"));
    }

    #[test]
    fn the_read_scripts_only_read_and_the_tasks_use_fixed_names_and_the_system_sid() {
        for text in [
            read_values_script(FirewallProfile::Private),
            read_facts_script(FirewallProfile::Private),
            verify_dir_script().to_owned(),
        ] {
            assert!(
                !text.contains("Set-NetFirewallProfile"),
                "reads never write"
            );
            assert!(!text.contains("ProgramData"), "no ProgramData influence");
        }
        assert!(
            schedule_script().contains("-UserId 'S-1-5-18'"),
            "principal is the SYSTEM SID"
        );
        assert!(schedule_script().contains(BOOT_TASK) && schedule_script().contains(DEADLINE_TASK));
        assert!(!schedule_script().contains("ProgramData"));
        assert!(schedule_script().contains("$deadline.StartBoundary"));
        assert!(schedule_script().contains("UtcDateTime.AddSeconds(1).ToString"));
    }

    #[test]
    fn the_host_read_is_the_review_input_and_an_off_profile_is_ready() {
        let host = FakeHost::off();
        let facts = host.read_facts(FirewallProfile::Public).expect("facts");
        let r = local_review(facts, start_time());
        assert!(matches!(
            r.outcome,
            zorva_core::windows_firewall_change::ReviewOutcome::Ready { .. }
        ));
    }

    #[test]
    fn the_unschedule_script_removes_both_fixed_tasks() {
        let text = unschedule_script();
        assert!(text.contains(BOOT_TASK) && text.contains(DEADLINE_TASK));
        assert!(
            text.contains("Get-ScheduledTask") && text.contains("-ErrorAction Stop"),
            "a missing task is not an error"
        );
    }

    #[test]
    fn the_trial_folder_and_binary_are_the_fixed_installed_paths() {
        assert_eq!(TRIAL_DIR, r"C:\Program Files\Zorva\firewall-trial");
        assert_eq!(INSTALLED_BINARY, r"C:\Program Files\Zorva\zorva-cli.exe");
        assert!(TRIAL_DIR.starts_with(r"C:\Program Files\Zorva\"));
        assert!(!TRIAL_DIR.to_ascii_lowercase().contains("programdata"));
    }

    #[test]
    fn an_existing_folder_is_verified_and_never_changed() {
        assert_eq!(dir_action(true), DirAction::Verify);
        assert_eq!(dir_action(false), DirAction::Create);
    }

    #[test]
    fn the_admin_only_check_refuses_other_owners_principals_and_reparse_points() {
        let admins = "S-1-5-32-544".to_owned();
        let system = "S-1-5-18".to_owned();
        let users = "S-1-5-32-545".to_owned();
        assert!(acl_is_admin_only(
            false,
            &admins,
            &[admins.clone(), system.clone()]
        ));
        assert!(!acl_is_admin_only(
            false,
            &admins,
            &[admins.clone(), users.clone()]
        ));
        assert!(!acl_is_admin_only(
            false,
            &users,
            std::slice::from_ref(&admins)
        ));
        assert!(!acl_is_admin_only(
            true,
            &admins,
            std::slice::from_ref(&admins)
        ));
        assert!(!acl_is_admin_only(
            false,
            &admins,
            std::slice::from_ref(&admins)
        ));
        assert!(!acl_is_admin_only(
            false,
            &system,
            std::slice::from_ref(&system)
        ));
        assert!(!acl_is_admin_only(false, &admins, &[]));
    }
}
