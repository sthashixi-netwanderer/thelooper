//! The panel and the launcher only send requests. The dashboard owns the
//! daemon connection and publishes the same status even with no window open.
#[cfg(any(windows, target_os = "macos"))]
pub use super::native_tray::{claim_instance, start};
use super::{AppCommand, Dashboard, Page};
#[cfg(target_os = "linux")]
use async_channel::Sender;
use gpui::Context;
#[cfg(target_os = "linux")]
use gpui::{App, Entity};
#[cfg(target_os = "linux")]
use ksni::{Icon, MenuItem, ToolTip, Tray, blocking::TrayMethods, menu::StandardItem};
#[cfg(target_os = "linux")]
use std::{sync::LazyLock, time::Duration};
use thelooper_gui::client::ActionKind;
use thelooper_proto::State;
#[cfg(target_os = "linux")]
use zbus::blocking::{Connection, connection::Builder};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Show,
    Connect,
    Disconnect,
    Quit,
    Available(bool),
}

#[cfg(target_os = "linux")]
struct Launcher(Sender<Request>);

#[cfg(target_os = "linux")]
#[zbus::interface(name = "org.thelooper.Desktop")]
impl Launcher {
    fn show(&self) {
        let _ = self.0.try_send(Request::Show);
    }
}

/// None means a running instance handled the launch.
#[cfg(target_os = "linux")]
pub fn claim_instance(requests: Sender<Request>, demo: bool) -> zbus::Result<Option<Connection>> {
    let name = if demo {
        "org.thelooper.Demo"
    } else {
        "org.thelooper.Desktop"
    };
    const PATH: &str = "/org/thelooper/Desktop";
    let bus = Builder::session()?
        .method_timeout(Duration::from_secs(3))
        .serve_at(PATH, Launcher(requests))?
        .build()?;
    // The default flags allow a second process to replace the first owner.
    match bus.request_name_with_flags(name, zbus::fdo::RequestNameFlags::DoNotQueue.into()) {
        Ok(_) => Ok(Some(bus)),
        Err(zbus::Error::NameTaken) => {
            bus.call_method(Some(name), PATH, Some("org.thelooper.Desktop"), "Show", &())?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indicator {
    Idle,
    Pending,
    Verified,
    Error,
}

impl Indicator {
    pub fn png(self) -> &'static [u8] {
        match self {
            Self::Idle => include_bytes!("../../../packaging/tray-idle.png"),
            Self::Pending => include_bytes!("../../../packaging/tray-pending.png"),
            Self::Verified => include_bytes!("../../../packaging/thelooper-48.png"),
            Self::Error => include_bytes!("../../../packaging/tray-error.png"),
        }
    }
}

#[test]
fn every_tray_state_has_a_distinct_decodable_icon() {
    use Indicator::*;
    let icons = [Idle, Pending, Verified, Error]
        .map(|state| image::load_from_memory(state.png()).unwrap().into_rgba8());
    for (i, icon) in icons.iter().enumerate() {
        assert!(!icons[..i].contains(icon));
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TrayState {
    pub label: String,
    pub indicator: Indicator,
    pub action: Option<Request>,
}

impl Dashboard {
    pub(super) fn power_action(&self) -> Option<Request> {
        let s = &self.state;
        if !s.daemon_online
            || s.is_disconnecting()
            || s.pending_action == Some(ActionKind::Disconnect)
        {
            None
        } else if s.is_armed() {
            Some(Request::Disconnect)
        } else if s.pending_action == Some(ActionKind::Connect) {
            None
        } else {
            Some(Request::Connect)
        }
    }

    pub(super) fn switch(&mut self, request: Request, cx: &mut Context<Self>) {
        // A panel may still have the old menu open when the daemon changes state.
        if self.power_action() != Some(request) {
            return;
        }
        self.go(Page::Home, cx);
        self.send(
            if request == Request::Connect {
                AppCommand::Connect
            } else {
                AppCommand::Disconnect
            },
            cx,
        );
    }

    pub(super) fn tray_state(&self) -> TrayState {
        let s = &self.state;
        let (title, detail, _) = self.status();
        let mut indicator = if !s.daemon_online {
            if self.installing || s.daemon_error.is_none() {
                Indicator::Pending
            } else {
                Indicator::Error
            }
        } else {
            match s.state {
                State::Disconnected => Indicator::Idle,
                State::Connecting { .. } | State::Disconnecting => Indicator::Pending,
                State::Connected { .. } if s.verify_pending => Indicator::Pending,
                State::Connected { .. } if s.verified() => Indicator::Verified,
                _ => Indicator::Error,
            }
        };
        let label = if indicator == Indicator::Verified {
            if let Some(notice) = self.history.notice() {
                indicator = if self.history.warning().is_some() {
                    Indicator::Error
                } else {
                    Indicator::Pending
                };
                format!("{detail} · {notice}")
            } else {
                format!("{title} · {detail}")
            }
        } else {
            title.into()
        };
        TrayState {
            label,
            indicator,
            action: self.power_action(),
        }
    }
}

#[cfg(target_os = "linux")]
fn icon(bytes: &[u8]) -> Icon {
    let image = image::load_from_memory(bytes)
        .expect("embedded tray icon")
        .into_rgba8();
    let (width, height) = image.dimensions();
    let mut data = image.into_raw();
    // StatusNotifierItem expects ARGB in network byte order.
    for pixel in data.as_chunks_mut::<4>().0 {
        pixel.rotate_right(1);
    }
    Icon {
        width: width as i32,
        height: height as i32,
        data,
    }
}

#[cfg(target_os = "linux")]
struct Panel {
    requests: Sender<Request>,
    state: TrayState,
    demo: bool,
}

#[cfg(target_os = "linux")]
impl Panel {
    fn send(&self, request: Request) {
        let _ = self.requests.try_send(request);
    }
}

#[cfg(target_os = "linux")]
impl Tray for Panel {
    fn id(&self) -> String {
        if self.demo {
            "thelooper-demo"
        } else {
            "thelooper"
        }
        .into()
    }
    fn title(&self) -> String {
        if self.demo {
            "TheLooper Demo"
        } else {
            "TheLooper"
        }
        .into()
    }
    fn activate(&mut self, _: i32, _: i32) {
        self.send(Request::Show);
    }
    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        self.send(Request::Available(false));
        true
    }
    fn watcher_online(&self) {
        self.send(Request::Available(true));
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        static IDLE: LazyLock<Icon> = LazyLock::new(|| icon(Indicator::Idle.png()));
        static PENDING: LazyLock<Icon> = LazyLock::new(|| icon(Indicator::Pending.png()));
        static VERIFIED: LazyLock<Icon> = LazyLock::new(|| icon(Indicator::Verified.png()));
        static ERROR: LazyLock<Icon> = LazyLock::new(|| icon(Indicator::Error.png()));
        let current = match self.state.indicator {
            Indicator::Idle => &IDLE,
            Indicator::Pending => &PENDING,
            Indicator::Verified => &VERIFIED,
            Indicator::Error => &ERROR,
        };
        vec![(**current).clone()]
    }
    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.title(),
            description: self.state.label.clone(),
            ..Default::default()
        }
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let item = |label: &str, request: Request, visible: bool| {
            StandardItem {
                label: label.into(),
                visible,
                enabled: visible,
                activate: Box::new(move |panel: &mut Panel| panel.send(request)),
                ..Default::default()
            }
            .into()
        };
        let prefix = if self.demo { "Demo · " } else { "" };
        vec![
            StandardItem {
                label: format!("{prefix}{}", self.state.label),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            // Keep different menu IDs so a delayed Connect never means Disconnect.
            item(
                "Connect",
                Request::Connect,
                self.state.action == Some(Request::Connect),
            ),
            item(
                "Disconnect",
                Request::Disconnect,
                self.state.action == Some(Request::Disconnect),
            ),
            item("Show TheLooper", Request::Show, true),
            MenuItem::Separator,
            item("Quit TheLooper", Request::Quit, true),
        ]
    }
}

#[cfg(target_os = "linux")]
pub fn start(view: &Entity<Dashboard>, requests: Sender<Request>, cx: &mut App) {
    let mut last = view.read(cx).tray_state();
    let panel = Panel {
        requests: requests.clone(),
        state: last.clone(),
        demo: view.read(cx).demo,
    };
    let (tx, rx) = async_channel::unbounded();
    cx.observe(view, move |view, cx| {
        let next = view.read(cx).tray_state();
        if next != last {
            last = next.clone();
            let _ = tx.try_send(next);
        }
    })
    .detach();
    // Never block the GPUI event loop on a panel or session-bus round trip.
    std::thread::spawn(move || {
        let handle = match panel.spawn() {
            Ok(handle) => handle,
            Err(e) => {
                eprintln!("No system tray: {e}");
                return;
            }
        };
        let _ = requests.try_send(Request::Available(true));
        while let Ok(state) = rx.recv_blocking() {
            if handle.update(|panel| panel.state = state).is_none() {
                let _ = requests.try_send(Request::Available(false));
                break;
            }
        }
    });
}
