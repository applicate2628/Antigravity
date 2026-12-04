//! Concrete handoff between admission/preparation and the retained owner.
use crate::binary_profile::{WslLaunchProfile, WslTransport};
use crate::settings::Settings;
use crate::windows_coordinator::{vendor_launch::VendorWslLaunch, session,
    windows_installation::{self, CheckedPath, LocalRelayObservation, NativeObjectId, PackageAssets, RuntimeRead, VendorLane}};
use std::ffi::OsString;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) enum VendorAdmission {
    PassThrough { program: CheckedPath, launch: VendorWslLaunch, lane: VendorLane },
    Selected { read: RuntimeRead, lane: VendorLane, preparation: RuntimePreparationInput },
}

pub(crate) struct RuntimePreparationInput {
    pub(super) launch: VendorWslLaunch,
    pub(super) settings: Settings,
    pub(super) host_path: std::path::PathBuf,
    pub(super) host_native_id: NativeObjectId,
    pub(super) host_sha256: String,
    pub(super) revision: u64,
}

pub(crate) struct RuntimeRecipe {
    pub(super) program: CheckedPath,
    pub(super) launch: VendorWslLaunch,
    pub(super) launcher: String,
    pub(super) eligibility: bool,
    pub(super) transport: RuntimeTransport,
    pub(super) automatic: bool,
}

pub(super) enum RuntimeTransport {
    Disabled,
    Gateway(Option<session::SessionSpec>),
    DesktopRelay {
        admission: DesktopRelayAdmission,
        assets: PackageAssets,
        reused_helper: Option<crate::windows_coordinator::ExistingRuntimeHelper>,
    },
}

pub(super) struct DesktopRelayAdmission {
    distro: String,
    saved: [u8; 32],
    observer: LocalRelayObservation,
}

impl DesktopRelayAdmission {
    pub(super) fn receive(program: &CheckedPath, distro: &str, saved: [u8; 32],
        assets: &PackageAssets, cancel: &AtomicBool) -> Result<Self, String> {
        let admission = Self::receive_observer(distro, saved, cancel)?;
        admission.verify(program, assets, cancel)?;
        Ok(admission)
    }

    pub(super) fn receive_observer(distro: &str, saved: [u8; 32], cancel: &AtomicBool) -> Result<Self, String> {
        let observer = cancelled_or(windows_installation::observe_wsl_desktop_relay(cancel)
            .map_err(|error| format!("Mirrored WSL could not verify the Desktop relay owner: {error}")), cancel)?
            .filter(|value| value.desktop_endpoint().is_some())
            .ok_or("Mirrored WSL requires a qualified running Desktop loopback relay")?;
        Ok(Self { distro: distro.to_owned(), saved, observer })
    }

    pub(super) fn verify(&self, program: &CheckedPath, assets: &PackageAssets, cancel: &AtomicBool)
        -> Result<(), String> {
        self.recheck_intent(cancel)?;
        cancelled_or(crate::windows_coordinator::verify_desktop_relay(program, &self.distro, assets, &self.observer, cancel), cancel)?;
        self.recheck_intent(cancel)
    }

    pub(super) fn recheck(&self, program: &CheckedPath, cancel: &AtomicBool) -> Result<(), String> {
        if !cancelled_or(crate::windows_coordinator::mirrored_network_mode(program, &self.distro, cancel), cancel)? {
            return Err("WSL topology changed after Desktop relay qualification".into());
        }
        cancelled_or(crate::windows_coordinator::recheck_desktop_relay(&self.observer, cancel), cancel)?;
        self.recheck_intent(cancel)
    }

    pub(super) fn recheck_intent(&self, cancel: &AtomicBool) -> Result<(), String> {
        cancelled_or(Ok(()), cancel)?;
        let settings = crate::settings::receive_saved_intent(&self.saved)?;
        let selected = settings.wsl.as_ref().filter(|selection| selection.enabled)
            .ok_or("Mirrored WSL selection is no longer enabled")?;
        if selected.distros.iter().filter(|name| *name == &self.distro).count() != 1
            || !super::wants_transport(&settings) {
            return Err("Mirrored WSL relay intent differs".into());
        }
        Ok(())
    }
}

fn cancelled_or<T>(result: Result<T, String>, cancel: &AtomicBool) -> Result<T, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(match result {
            Err(reason) if reason.starts_with("Cancelled:") => reason,
            Err(reason) => format!("Cancelled: {reason}"),
            Ok(_) => "Cancelled: Desktop relay qualification interrupted".into(),
        });
    }
    result
}

#[cfg(test)]
#[test]
fn cancelled_relay_qualification_retains_the_underlying_diagnostic() {
    let cancel = AtomicBool::new(true);
    assert_eq!(cancelled_or(Err::<(), _>("private metadata stopped".into()), &cancel).unwrap_err(),
        "Cancelled: private metadata stopped");
    assert!(cancelled_or(Ok(()), &cancel).unwrap_err().starts_with("Cancelled:"));
}

impl RuntimeRecipe {
    pub(crate) fn take_gateway(&mut self) -> Option<session::SessionSpec> {
        match &mut self.transport {
            RuntimeTransport::Gateway(spec) => spec.take(),
            _ => None,
        }
    }

    pub(crate) fn recheck_before_spawn(&self, cancel: &AtomicBool) -> Result<(), String> {
        if let RuntimeTransport::DesktopRelay { admission, assets, reused_helper } = &self.transport {
            admission.verify(&self.program, assets, cancel)?;
            if let Some(helper) = reused_helper {
                helper.recheck(&self.program, &self.launch.distro, assets, cancel)?;
                admission.recheck_intent(cancel)?;
            }
        }
        Ok(())
    }

    /// Only the final actual WSL consumer receives the original streams. All
    /// preparation is already received through private metadata channels.
    pub(crate) fn command(&self, endpoint: Option<session::AuthenticatedEndpoint<'_>>, inherited: &[(OsString, OsString)]) -> Result<Command, String> {
        self.program.recheck()?;
        let profile = WslLaunchProfile { eligibility: self.eligibility, transport: match &self.transport {
            RuntimeTransport::Disabled => WslTransport::Disabled,
            RuntimeTransport::Gateway(_) => WslTransport::Gateway,
            RuntimeTransport::DesktopRelay { .. } => WslTransport::DesktopRelay,
        } };
        let desktop_endpoint = match &self.transport {
            RuntimeTransport::DesktopRelay { admission, .. } => Some(admission.observer.desktop_endpoint()
                .ok_or("qualified Desktop relay endpoint required")?.0),
            _ => None,
        };
        let script = if desktop_endpoint.is_some() {
            r#"agLauncher=$1; agEligibility=$2; agTransport=$3; agAutomatic=$4; agVersion=$5; agPort=$6; shift 6; ANTIGRAVITY_VSCODE_HOST=1 exec "$agLauncher" --vendor-serve --profile "$agEligibility" "$agTransport" "$agAutomatic" "$agPort" "$HOME/.antigravity-server/bin/$agVersion/language_server" -- "$@""#
        } else {
            r#"agLauncher=$1; agEligibility=$2; agTransport=$3; agAutomatic=$4; agVersion=$5; shift 5; ANTIGRAVITY_VSCODE_HOST=1 exec "$agLauncher" --vendor-serve --profile "$agEligibility" "$agTransport" "$agAutomatic" "$HOME/.antigravity-server/bin/$agVersion/language_server" -- "$@""#
        };
        let mut command = Command::new(self.program.as_path());
        command.args(["-d", &self.launch.distro, "--exec", "sh", "-c", script,
            "sh", &self.launcher, profile.eligibility_argument(),
            profile.transport.argument(), if self.automatic { "1" } else { "0" }, &self.launch.server_version]);
        if let Some(addr) = desktop_endpoint { command.arg(addr.port().to_string()); }
        command.args(&self.launch.server_args);
        use crate::windows_coordinator::child_environment::{plan_authenticated_child_environment, plan_desktop_relay_environment};
        let plan = match &self.transport {
            RuntimeTransport::Gateway(_) => {
                let received = endpoint.ok_or("authenticated gateway endpoint required")?;
                Some(plan_authenticated_child_environment(inherited, received.endpoint, received.credential))
            }
            RuntimeTransport::DesktopRelay { .. } if endpoint.is_none() => {
                Some(plan_desktop_relay_environment(inherited, desktop_endpoint.ok_or("qualified Desktop relay endpoint required")?))
            }
            RuntimeTransport::Disabled if endpoint.is_none() => None,
            _ => return Err("unselected transport endpoint".into()),
        }.transpose().map_err(|_| "private WSL environment binding conflict")?;
        let environment = plan.as_ref().map_or(inherited, |plan| plan.environment());
        command.env_clear().envs(environment.iter().cloned());
        if profile.transport == WslTransport::DesktopRelay && command.get_envs().count() != environment.len() {
            return Err("private WSL environment binding conflict".into());
        }
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
        Ok(command)
    }
}

pub(crate) fn passthrough_command(program: &CheckedPath, launch: &VendorWslLaunch) -> Result<Command, String> {
    program.recheck()?;
    let mut command = Command::new(program.as_path());
    command.args(["-d", &launch.distro, "--exec", "sh", "-c",
        r#"agVersion=$1; shift; ANTIGRAVITY_VSCODE_HOST=1 exec "$HOME/.antigravity-server/bin/$agVersion/language_server" "$@""#,
        "sh", &launch.server_version]).args(&launch.server_args);
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x0800_0000);
    Ok(command)
}
