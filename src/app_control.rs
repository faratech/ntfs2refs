//! App Control's origin claims on the running Windows volume.
//!
//! App Control (and Smart App Control, which is built on it) records why it
//! trusts a file in kernel-managed extended attributes: its origin claim and
//! the hash kept with it (`ntfs_extended_attributes::is_origin_claim`). Only
//! the kernel writes them, so the converted volume cannot have them; without
//! them Windows asks again, by reputation, the next time each file runs.
//! Where Smart App Control is on, or another App Control policy is enforced,
//! a program trusted only because of how it was installed could then be
//! blocked. The running-Windows route says so before its restart, warns where
//! it sees enforcement, and asks to leave the claims behind
//! (`--drop-origin-claims` in the recovery environment).
use anyhow::{Result, ensure};

/// Smart App Control's state, from `VerifiedAndReputablePolicyState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SmartAppControl {
    Off,
    On,
    Evaluation,
    Unknown,
}

impl SmartAppControl {
    pub(crate) fn of_value(value: Option<u32>) -> Self {
        match value {
            Some(0) => Self::Off,
            Some(1) => Self::On,
            Some(2) => Self::Evaluation,
            _ => Self::Unknown,
        }
    }
    fn describe(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Evaluation => "in evaluation mode (it does not block)",
            Self::Unknown => "in a state this run could not read",
        }
    }
}

/// Policies Windows itself enforces that do not decide by origin claims:
/// they audit or evaluate (Smart App Control's evaluation and its
/// supplements), or block by other rules (the vulnerable-driver blocklist,
/// Windows' own endpoint policy), so leaving origin claims behind changes
/// nothing they do. All four were enforced on a Windows 11 26300 with Smart
/// App Control evaluating (2026-12-05).
const NOT_BY_ORIGIN_CLAIMS: [&str; 3] = [
    "Microsoft Windows Cross Certificates for Code Integrity Exceptions Audit Policy",
    "Microsoft Windows Driver Policy",
    "Microsoft Windows Endpoint Security Policy",
];

fn decides_by_origin_claims(policy: &str) -> bool {
    !(NOT_BY_ORIGIN_CLAIMS.contains(&policy)
        || policy.starts_with("VerifiedAndReputableDesktopEvaluation"))
}

/// The names of the policies `CiTool -lp` lists as currently enforced,
/// other than those that only audit or evaluate.
pub(crate) fn enforced_policies(listing: &str) -> Vec<String> {
    let mut enforced = Vec::new();
    let mut name: Option<String> = None;
    for line in listing.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("Friendly Name:") {
            name = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("Is Currently Enforced:")
            && value.trim().eq_ignore_ascii_case("true")
            && let Some(policy) = name.take()
            && decides_by_origin_claims(&policy)
        {
            enforced.push(policy);
        }
    }
    enforced
}

/// What the run says before it asks.
pub(crate) fn question(letter: char, sac: SmartAppControl, enforced: &[String]) -> String {
    let mut text = format!(
        "Files on {letter}: can carry App Control's SmartLocker records ($KERNEL.SMARTLOCKER.ORIGINCLAIM, its hash, an installer's uninstall strings): why Windows trusts a program, kept by the kernel, which only the kernel writes. The converted volume cannot have them; without them Windows asks again, by the program's reputation, the next time each runs. Smart App Control is {}.",
        sac.describe()
    );
    if sac == SmartAppControl::On || !enforced.is_empty() {
        text.push_str(&format!(
            " Warning: {}. A program trusted only because of how it was installed (by a managed installer, or inheriting its installer's reputation) may be blocked after the conversion until it is installed again or allowed.",
            if enforced.is_empty() {
                "Smart App Control is on and enforces".to_owned()
            } else {
                format!("App Control policies are enforced here: {}", enforced.join(", "))
            }
        ));
    }
    text
}

/// Reads Smart App Control's state and the enforced policies, says what
/// leaving the origin claims behind means here and asks. True where the
/// user agrees; errs, with nothing changed, where not: a Windows volume
/// with such claims is not converted otherwise.
#[cfg(windows)]
pub(crate) fn offer(letter: char, confirm: &mut dyn FnMut(&str) -> Result<bool>) -> Result<bool> {
    let state = crate::running_windows::tool(
        "reg.exe",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy",
            "/v",
            "VerifiedAndReputablePolicyState",
        ],
    )
    .ok()
    .and_then(|text| {
        text.split_whitespace()
            .last()
            .and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), 16).ok())
    });
    let sac = SmartAppControl::of_value(state);
    let enforced = crate::running_windows::tool("CiTool.exe", &["-lp"])
        .map(|text| enforced_policies(&text))
        .unwrap_or_default();
    println!("{}", question(letter, sac, &enforced));
    ensure!(
        confirm("Leave App Control's origin claims behind in the conversion? [y/N]")?,
        "{letter}: keeps App Control's origin claims, which the conversion cannot carry over: a Windows volume with them is not converted. Nothing was changed."
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CiTool -lp` on a Windows 11 26300 with Smart App Control in
    /// evaluation mode (2026-12-05): two enforced policies, both audit or
    /// evaluation only.
    const LISTING: &str = "
    Policy ID: 1283ac0f-fff1-49ae-ada1-8a933130cad6
    Base Policy ID: 1283ac0f-fff1-49ae-ada1-8a933130cad6
    Friendly Name: VerifiedAndReputableDesktopEvaluation
    Is Currently Enforced: true
    Is Authorized: true
    Policy ID: 784c4414-79f4-4c32-a6a5-f0fb42a51d0d
    Friendly Name: Microsoft Windows Cross Certificates for Code Integrity Exceptions Audit Policy
    Is Currently Enforced: true
    Policy ID: 82443e1e-8a39-4b4a-96a8-f40ddc00b9f3
    Friendly Name: WindowsE_Lockdown_Policy
    Is Currently Enforced: false
";

    #[test]
    fn audit_and_evaluation_policies_are_not_enforcement() {
        assert!(enforced_policies(LISTING).is_empty());
        // Windows' own, enforced on that machine, that do not decide by
        // origin claims.
        let windows_own = format!(
            "{LISTING}    Friendly Name: VerifiedAndReputableDesktopEvaluationFlightSupplemental\n    Is Currently Enforced: true\n    Friendly Name: Microsoft Windows Driver Policy\n    Is Currently Enforced: true\n    Friendly Name: Microsoft Windows Endpoint Security Policy\n    Is Currently Enforced: true\n"
        );
        assert!(enforced_policies(&windows_own).is_empty());
        let with_intune = format!(
            "{LISTING}    Friendly Name: Contoso Managed Installer\n    Is Currently Enforced: true\n"
        );
        assert_eq!(
            enforced_policies(&with_intune),
            ["Contoso Managed Installer"]
        );
    }

    #[test]
    fn the_question_warns_only_where_something_enforces() {
        let quiet = question('C', SmartAppControl::of_value(Some(2)), &[]);
        assert!(
            quiet.contains("Smart App Control is in evaluation mode"),
            "{quiet}"
        );
        assert!(!quiet.contains("Warning"), "{quiet}");
        let on = question('C', SmartAppControl::of_value(Some(1)), &[]);
        assert!(
            on.contains("Warning: Smart App Control is on and enforces"),
            "{on}"
        );
        let policy = question(
            'C',
            SmartAppControl::Off,
            &["Contoso Managed Installer".into()],
        );
        assert!(
            policy.contains("App Control policies are enforced here: Contoso Managed Installer"),
            "{policy}"
        );
    }
}
