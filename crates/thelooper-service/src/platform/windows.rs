use super::owner;
use std::ffi::OsString;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;
use thelooper_proto::DEFAULT_SOCKET_PATH;
pub use tokio::net::windows::named_pipe::NamedPipeServer as Stream;
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::oneshot;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Threading::GetCurrentProcess,
    },
};

const NAME: &str = "TheLooper";
// This is a SERVICE_WIN32_OWN_PROCESS service, with one SCM registration.
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();

define_windows_service!(dispatch, service_main);

pub fn run() -> io::Result<()> {
    service_dispatcher::start(NAME, dispatch).map_err(io::Error::other)
}

fn report(state: ServiceState, exit_code: ServiceExitCode) -> io::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    let status = STATUS
        .get()
        .ok_or_else(|| io::Error::other("service not registered"))?;
    status
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code,
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(30)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
        .map_err(io::Error::other)
}

fn service_main(_: Vec<OsString>) {
    let (stop, shutdown) = oneshot::channel();
    let mut stop = Some(stop);
    let handler = move |control| {
        match control {
            ServiceControl::Interrogate => (),
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = report(ServiceState::StopPending, ServiceExitCode::NO_ERROR);
                if let Some(stop) = stop.take() {
                    let _ = stop.send(());
                }
            }
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else {
        // Without a status handle SCM observes a failed service start.
        return;
    };
    if STATUS.set(handle).is_err() {
        return;
    }
    let result = start(shutdown);
    let exit_code = match result {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(err) => match err.raw_os_error() {
            Some(code) => ServiceExitCode::Win32(code as u32),
            None => ServiceExitCode::ServiceSpecific(1),
        },
    };
    let _ = report(ServiceState::Stopped, exit_code);
}

fn start(shutdown: oneshot::Receiver<()>) -> io::Result<()> {
    use windows_sys::Win32::System::Console::{AllocConsole, GetConsoleCP};
    report(ServiceState::StartPending, ServiceExitCode::NO_ERROR)?;
    own_process_tree()?;
    // A private console in service session 0 lets us signal the tunnel's
    // process group on shutdown. No console is created in the user's session.
    if unsafe { GetConsoleCP() == 0 && AllocConsole() == 0 } {
        return Err(io::Error::last_os_error());
    }
    tokio::runtime::Runtime::new()?.block_on(crate::service::run(shutdown))
}

pub fn adapter_present() -> io::Result<bool> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2};
    let mut table = null_mut();
    // SAFETY: IP Helper returns a table of NumEntries contiguous rows on success.
    // Only borrow the variable-length array until FreeMibTable.
    unsafe {
        let status = GetIfTable2(&mut table);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        let present = rows.iter().any(|row| {
            let end = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            String::from_utf16_lossy(&row.Alias[..end]).eq_ignore_ascii_case(crate::config::ADAPTER)
        });
        FreeMibTable(table.cast());
        Ok(present)
    }
}

fn own_process_tree() -> io::Result<()> {
    // SAFETY: the unnamed job has a non-inheritable handle. On failure before
    // assignment OwnedHandle closes it. All children inherit job membership.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the limits pointer and byte count match the job information class.
    unsafe {
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
            || AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    // The service itself is a member: closing early would kill it before SCM
    // receives Stopped. Process exit (including a crash) closes this last handle.
    std::mem::forget(job);
    Ok(())
}

pub struct Listener {
    pending: Stream,
    sid: String,
}

impl Listener {
    pub fn bind() -> io::Result<Self> {
        let sid = owner::windows_sid(&owner::read()?)?.to_owned();
        let pending = create_pipe(DEFAULT_SOCKET_PATH, &sid, true)?;
        // Don't advertise readiness until the protected first instance exists.
        report(ServiceState::Running, ServiceExitCode::NO_ERROR)?;
        Ok(Self { pending, sid })
    }

    pub async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            let connected = self.pending.connect().await;
            // Keep the name continuously occupied between connections.
            let next = create_pipe(DEFAULT_SOCKET_PATH, &self.sid, false)?;
            let stream = std::mem::replace(&mut self.pending, next);
            if let Err(err) = connected {
                // A client can close its handle before ConnectNamedPipe runs.
                if matches!(
                    err.raw_os_error().map(|code| code as u32),
                    Some(ERROR_NO_DATA | ERROR_BROKEN_PIPE)
                ) {
                    continue;
                }
                return Err(err);
            }
            return Ok(stream);
        }
    }
}

fn create_pipe(path: &str, sid: &str, first: bool) -> io::Result<Stream> {
    // Protected DACL: LocalSystem and administrators manage the pipe. The
    // validated account SID gets the generic read/write rights Tokio requests.
    let sddl: Vec<_> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})\0")
        .encode_utf16()
        .collect();
    let mut descriptor = null_mut();
    // SAFETY: sddl is NUL-terminated; the API allocates a self-relative
    // descriptor, which remains alive through CreateNamedPipeW only.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, (&raw mut attrs).cast());
        LocalFree(descriptor);
        pipe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_to_join_an_existing_pipe_on_startup() {
        let path = format!(r"\\.\pipe\TheLooper-test-{}", uuid::Uuid::new_v4());
        let sid = "S-1-5-21-123-456-789-1001";
        let _first = create_pipe(&path, sid, true).unwrap();
        assert!(create_pipe(&path, sid, true).is_err());
    }
}
