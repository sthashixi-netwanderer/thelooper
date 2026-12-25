#![cfg_attr(windows, windows_subsystem = "windows")]

use gpui::{
    App, Bounds, Context, Entity, QuitMode, WindowBounds, WindowOptions, prelude::*, px, size,
};
use gpui_platform::application;
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thelooper_gui::{
    client::{AppCommand, AppEvent, install_service, spawn_bridge, uses_default_service},
    model::AppState,
};
use thelooper_proto::DEFAULT_SOCKET_PATH;

mod dashboard;
mod history;
#[cfg(any(windows, target_os = "macos"))]
mod native_tray;
mod tray;
#[cfg(any(target_os = "macos", all(unix, test)))]
mod tray_macos;
use tray::Request;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn main() {
    let demo = std::env::args().any(|a| a == "--demo");
    let socket = std::env::args()
        .skip_while(|a| a != "--socket")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| DEFAULT_SOCKET_PATH.into());
    let default_service = uses_default_service(demo, &socket);
    let (requests, actions) = async_channel::unbounded();
    // Keep the launcher alive until the event loop exits. Test sockets are independent.
    let _instance = if default_service || demo {
        match tray::claim_instance(requests.clone(), demo) {
            Ok(Some(instance)) => Some(instance),
            Ok(None) => return,
            Err(e) => {
                eprintln!("Desktop session unavailable: {e}");
                None
            }
        }
    } else {
        None
    };
    let app = application();
    #[cfg(target_os = "macos")]
    {
        let reopen = requests.clone();
        app.on_reopen(move |_| {
            let _ = reopen.try_send(Request::Show);
        });
    }
    app.run(move |cx: &mut App| {
        let (events, rx) = async_channel::unbounded();
        let (commands, incoming) = async_channel::unbounded();
        spawn_bridge(socket, demo, events, incoming);
        let view = cx.new(|cx: &mut Context<Dashboard>| {
            cx.spawn(async move |this, cx| {
                while let Ok(event) = rx.recv().await {
                    if this.update(cx, |view, cx| view.receive(event, cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    if this
                        .update(cx, |view, cx| {
                            view.retry_identity(cx);
                            if view.state.expire_toast(now_ms())
                                || (view.page == Page::Details && view.state.is_connected())
                            {
                                cx.notify();
                            }
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
            let mut view = Dashboard::new(commands, demo, default_service);
            if default_service {
                view.history = history::History::load();
            }
            view
        });
        tray::start(&view, requests, cx);
        // This task owns the model between windows. Serialize open requests so
        // double-clicking a launcher or tray icon cannot create two windows.
        cx.spawn(async move |cx| {
            let mut request = Request::Show;
            loop {
                match request {
                    Request::Show => {
                        let opened = cx.update(|cx| show(&view, cx));
                        if let Some(opened) = opened
                            && let Err(e) = opened.await
                        {
                            eprintln!("Could not open TheLooper: {e}");
                            cx.update(|cx| cx.quit());
                            break;
                        }
                    }
                    Request::Available(available) => cx.update(|cx| {
                        cx.set_quit_mode(if available {
                            QuitMode::Explicit
                        } else {
                            QuitMode::LastWindowClosed
                        });
                        view.update(cx, |v, cx| {
                            v.tray_available = available;
                            cx.notify();
                        });
                    }),
                    Request::Quit => {
                        cx.update(|cx| cx.quit());
                        break;
                    }
                    Request::Connect | Request::Disconnect => {
                        view.update(cx, |v, cx| v.switch(request, cx));
                    }
                }
                let Ok(next) = actions.recv().await else {
                    break;
                };
                request = next;
            }
        })
        .detach();
    });
}

fn show(
    view: &Entity<Dashboard>,
    cx: &mut App,
) -> Option<gpui::Task<gpui::Result<gpui::WindowHandle<Dashboard>>>> {
    cx.activate(true);
    if let Some(window) = cx.windows().first() {
        let _ = window.update(cx, |_, window, _| window.activate_window());
        return None;
    }
    view.update(cx, |v, cx| v.go(Page::Home, cx));
    let view = view.clone();
    let bounds = Bounds::centered(None, size(px(490.), px(310.)), cx);
    let icon = image::load_from_memory(thelooper_gui::assets::LOGO)
        .expect("embedded window icon")
        .into_rgba8();
    Some(cx.open_window(
        WindowOptions {
            app_id: Some("thelooper".into()),
            icon: Some(icon.into()),
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(390.), px(310.))),
            ..Default::default()
        },
        move |window, _| {
            window.set_window_title("TheLooper");
            view
        },
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Details,
    Settings,
    Log,
    History,
}

struct Dashboard {
    state: AppState,
    commands: async_channel::Sender<AppCommand>,
    demo: bool,
    default_service: bool,
    setup_allowed: bool,
    attempted: bool,
    installing: bool,
    setup_error: Option<String>,
    page: Page,
    picking_country: bool,
    tray_available: bool,
    history: history::History,
}

impl Dashboard {
    fn new(commands: async_channel::Sender<AppCommand>, demo: bool, default_service: bool) -> Self {
        Self {
            state: AppState::new(now_ms()),
            commands,
            demo,
            default_service,
            // Standalone installers provision the service before launching the GUI.
            setup_allowed: cfg!(target_os = "linux") && default_service,
            attempted: false,
            installing: false,
            setup_error: None,
            page: Page::Home,
            picking_country: false,
            tray_available: false,
            history: history::History::default(),
        }
    }

    fn receive(&mut self, event: AppEvent, cx: &mut Context<Self>) {
        let action = match &event {
            AppEvent::ActionResult { action, result } if !matches!(result, Err(e) if e.code == "stale") => {
                Some((*action, result.is_ok()))
            }
            _ => None,
        };
        let before = self.state.connected_since();
        let snapshot = matches!(event, AppEvent::Snapshot(_));
        self.state.apply(event, now_ms());
        if snapshot || !self.state.daemon_online || before != self.state.connected_since() {
            self.history.reset();
        }
        if let Some((kind, ok)) = action {
            self.identity_result(kind, ok, cx);
        }
        if self.state.daemon_online {
            self.attempted = true;
            self.setup_error = None;
            if self.state.needs_check() {
                self.send(AppCommand::Verify, cx);
            }
        } else if !self.state.daemon_missing {
            self.setup_error = None;
        } else if !self.attempted && self.setup_allowed {
            self.setup(cx);
        }
        if !self.can_pick_country() {
            self.picking_country = false;
        }
        cx.notify();
    }

    fn setup(&mut self, cx: &mut Context<Self>) {
        if self.installing || !self.setup_allowed || !self.state.daemon_missing {
            return;
        }
        self.attempted = true;
        self.installing = true;
        self.setup_error = None;
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async { install_service() }).await;
            if result.is_ok() {
                // Allow two bridge retries before reporting a missing socket.
                cx.background_executor().timer(Duration::from_secs(5)).await;
            }
            let _ = this.update(cx, |view, cx| {
                view.installing = false;
                if view.state.daemon_missing {
                    view.setup_error = Some(result.err().unwrap_or_else(|| {
                        "The service did not respond. Check thelooperd.service in the system journal.".into()
                    }));
                }
                cx.notify();
            });
        }).detach();
        cx.notify();
    }

    fn send(&mut self, cmd: AppCommand, cx: &mut Context<Self>) {
        if !self.state.daemon_online {
            return;
        }
        let action = cmd.action();
        if self.commands.try_send(cmd).is_ok() {
            use thelooper_gui::client::ActionKind;
            match action {
                ActionKind::Verify | ActionKind::NewIdentity => self.history.cancel_check(),
                ActionKind::Disconnect | ActionKind::SetCountry | ActionKind::Connect => {
                    self.history.reset()
                }
                _ => (),
            }
            self.state.begin_action(action);
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thelooper_proto::{State, VerifyMode, VerifyResult};

    #[test]
    fn default_service_allows_resolver_sampling_without_linux_setup() {
        for (demo, normal, expected) in [
            (false, true, true),
            (false, false, false),
            (true, false, false),
        ] {
            let view = Dashboard::new(async_channel::unbounded().0, demo, normal);
            assert_eq!(view.default_service, expected);
        }
    }

    #[test]
    fn standalone_installs_never_offer_setup_or_promise_a_kill_switch() {
        let mut view = Dashboard::new(async_channel::unbounded().0, false, true);
        assert_eq!(view.setup_allowed, cfg!(target_os = "linux"));
        view.state.daemon_online = true;
        view.state.state = State::Degraded {
            since: 1,
            reason: "Tunnel stopped".into(),
            recovering: false,
        };
        assert_eq!(
            view.status().1.contains("Traffic is blocked"),
            cfg!(target_os = "linux")
        );
        assert_eq!(view.tray_state().indicator, tray::Indicator::Error);
    }

    #[test]
    fn tray_follows_the_window_and_rejects_stale_actions() {
        use crate::tray::{Indicator, Request};
        let mut view = Dashboard::new(async_channel::unbounded().0, false, true);
        assert_eq!(view.tray_state().action, None);
        view.state.daemon_online = true;
        assert_eq!(view.tray_state().action, Some(Request::Connect));
        view.state.state = State::Connected {
            since: 1,
            exit: None,
        };
        view.state.verify_pending = true;
        assert_eq!(view.tray_state().indicator, Indicator::Pending);
        assert_eq!(view.tray_state().action, Some(Request::Disconnect));
        view.state.verify_pending = false;
        assert_eq!(view.tray_state().indicator, Indicator::Error);
        view.state.verify = Some(VerifyResult {
            ip: "192.0.2.23".into(),
            country: None,
            is_tor: true,
            mode: VerifyMode::Transparent,
        });
        assert_eq!(view.tray_state().indicator, Indicator::Verified);
        assert!(view.tray_state().label.contains("192.0.2.23"));
        view.state
            .begin_action(thelooper_gui::client::ActionKind::Disconnect);
        assert_eq!(view.tray_state().action, None);
        view.state
            .apply(AppEvent::DaemonUnavailable("lost".into()), 1);
        assert_eq!(view.tray_state().indicator, Indicator::Error);
        assert!(!view.tray_state().label.contains("192.0.2.23"));
    }

    #[test]
    fn compact_status_shows_the_checked_address_and_recovery() {
        let mut view = Dashboard::new(async_channel::unbounded().0, false, true);
        view.state.daemon_online = true;
        assert_eq!(view.status().0, "Tor is off");
        view.state.state = State::Connected {
            since: 1,
            exit: None,
        };
        assert_eq!(view.status().0, "Exit unverified");
        view.state.verify_pending = true;
        assert_eq!(view.status().0, "Checking Tor");
        view.state.verify_pending = false;
        view.state.verify = Some(VerifyResult {
            ip: "192.0.2.23".into(),
            country: Some("nl".into()),
            is_tor: true,
            mode: VerifyMode::Transparent,
        });
        assert_eq!(view.status().0, "Tor verified");
        assert_eq!(view.status().1, "192.0.2.23 · NL");
        view.state.verify.as_mut().unwrap().is_tor = false;
        assert_eq!(view.status().0, "Tor check failed");
        view.state.state = State::CleanupFailed {
            reason: "nft busy".into(),
        };
        assert_eq!(view.status().0, "Retry disconnect");
        assert!(view.state.is_armed());
    }
}
