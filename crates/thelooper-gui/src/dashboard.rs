use super::{AppCommand, Dashboard, Page, now_ms};
use gpui::{
    Context, FontWeight, Render, SharedString, Window, div, prelude::*, px, relative, rgb, svg,
};
use thelooper_gui::{assets::*, model::ToastKind, theme::*};
use thelooper_proto::{LogLevel, SettingsPatch, State};

const COUNTRIES: [(&str, &str); 6] = [
    ("auto", "Automatic"),
    ("de", "Germany"),
    ("jp", "Japan"),
    ("nl", "Netherlands"),
    ("gb", "United Kingdom"),
    ("us", "United States"),
];

impl Dashboard {
    pub(super) fn status(&self) -> (&'static str, String, u32) {
        let s = &self.state;
        if !s.daemon_online {
            if self.installing {
                return (
                    "Setting up",
                    "Approve the system prompt to install the routing service.".into(),
                    DIM,
                );
            }
            if let Some(err) = &self.setup_error {
                return ("Setup incomplete", err.clone(), WARNING);
            }
            if let Some(err) = &s.daemon_error {
                return ("Status unknown", err.clone(), WARNING);
            }
            return ("Starting up", "Checking the routing service…".into(), DIM);
        }
        match &s.state {
            State::Disconnected => ("Tor is off", "Using your regular connection".into(), DIM),
            State::Connecting {
                progress, summary, ..
            } => ("Connecting to Tor", format!("{progress}% · {summary}"), DIM),
            State::Connected { .. } if s.verify_pending => {
                ("Checking Tor", "Checking your exit IP…".into(), DIM)
            }
            State::Connected { .. } => match &s.verify {
                Some(check) if s.verified() => {
                    let mut ip = check.ip.clone();
                    if let Some(country) = &check.country {
                        ip.push_str(&format!(" · {}", country.to_uppercase()));
                    }
                    ("Tor verified", ip, ACCENT)
                }
                Some(check) => (
                    "Tor check failed",
                    format!("{} isn't a known Tor exit.", check.ip),
                    ERROR,
                ),
                None => (
                    "Exit unverified",
                    "Couldn't confirm your exit IP.".into(),
                    WARNING,
                ),
            },
            State::Disconnecting => (
                "Disconnecting",
                "Restoring your regular connection…".into(),
                DIM,
            ),
            #[cfg(not(target_os = "linux"))]
            State::Degraded { recovering, .. } => (
                "Connection lost",
                if *recovering {
                    "Reconnecting. Traffic may use your regular connection."
                } else {
                    "Traffic may use your regular connection. Try Disconnect."
                }
                .into(),
                ERROR,
            ),
            #[cfg(target_os = "linux")]
            State::Degraded { .. } if s.settings.auto_reconnect => (
                "Connection lost",
                "Traffic is blocked while Tor reconnects.".into(),
                WARNING,
            ),
            #[cfg(target_os = "linux")]
            State::Degraded { .. } => (
                "Connection lost",
                "Traffic is blocked. Disconnect to go back online.".into(),
                ERROR,
            ),
            State::Failed { reason } => ("Connection failed", reason.clone(), ERROR),
            State::CleanupFailed { reason } => ("Retry disconnect", reason.clone(), ERROR),
        }
    }

    pub(super) fn can_pick_country(&self) -> bool {
        let s = &self.state;
        s.daemon_online
            && !s.verify_pending
            && s.pending_action.is_none()
            && (s.is_disconnected() || s.is_connected() || s.is_failed())
    }

    pub(super) fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        self.history.confirm_clear = false;
        self.history.visible = 30;
        self.picking_country = false;
        cx.notify();
    }

    fn header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let name = match self.page {
            Page::Home => "TheLooper",
            Page::Details => "Connection details",
            Page::Log => "Activity log",
            Page::History => "Address history",
            Page::Settings => "Settings",
        };
        let mut bar = row()
            .h(px(51.))
            .px(px(12.))
            .flex_shrink_0()
            .border_b_1()
            .border_color(rgb(BORDER));
        if self.page == Page::Home {
            bar = bar.child(gpui::img(HEADER_ICON.clone()).ml(px(8.)).size(px(25.)));
        } else {
            bar = bar.child(
                control("back", true, cx, |v, cx| {
                    v.go(
                        if matches!(v.page, Page::Log | Page::History) {
                            Page::Details
                        } else {
                            Page::Home
                        },
                        cx,
                    )
                })
                .size(px(34.))
                .justify_center()
                .rounded(px(6.))
                .child(icon(BACK, 19., TEXT)),
            );
        }
        bar = bar
            .child(text(name, 15., TEXT).font_weight(FontWeight::SEMIBOLD))
            .child(div().flex_1());
        if self.demo {
            bar = bar.child(text("Demo", 13., WARNING));
        }
        if self.page == Page::Home {
            bar = bar.child(
                control("settings", true, cx, |v, cx| v.go(Page::Settings, cx))
                    .size(px(36.))
                    .justify_center()
                    .rounded(px(6.))
                    .child(icon(MENU, 19., DIM)),
            );
        } else if self.state.daemon_online && self.state.is_armed() {
            bar = bar.child(self.power(cx));
        }
        bar
    }

    fn power(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = &self.state;
        let action = self.power_action();
        let active = s.daemon_online && s.is_armed();
        let (label, enabled) = if !s.daemon_online {
            if self.installing {
                ("Setting up…", false)
            } else if self.setup_allowed && s.daemon_missing {
                ("Retry setup", true)
            } else {
                ("Waiting…", false)
            }
        } else if active && action.is_none() {
            ("Stopping…", false)
        } else if active {
            ("Disconnect", true)
        } else {
            ("Connect", action.is_some())
        };
        let primary = !active && enabled;
        let fg = if primary {
            INK
        } else if enabled {
            TEXT
        } else {
            MUTED
        };
        row()
            .id("power")
            .w(px(118.))
            .h(px(if self.page == Page::Home { 41. } else { 34. }))
            .flex_shrink_0()
            .justify_center()
            .rounded(px(7.))
            .bg(rgb(if primary { ACCENT } else { BUTTON }))
            .child(text(label, 15., fg).font_weight(FontWeight::SEMIBOLD))
            .when(enabled, |b| {
                b.cursor_pointer()
                    .hover(|h| h.bg(rgb(if primary { 0xbcebd6 } else { 0x464a47 })))
                    .on_click(cx.listener(move |v, _, _, cx| {
                        if let Some(request) = action {
                            v.switch(request, cx);
                        } else if !v.state.daemon_online {
                            v.setup(cx);
                        }
                    }))
            })
    }

    fn home(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = &self.state;
        let (title, detail, color) = self.status();
        let mut status = column()
            .flex_1()
            .min_w_0()
            .gap(px(4.))
            .child(text(title, 25., TEXT).font_weight(FontWeight::SEMIBOLD))
            .child(text(detail, 14., color));
        if s.daemon_online
            && let State::Connecting { progress, .. } = s.state
        {
            status = status.child(
                div().w_full().mt(px(3.)).bg(rgb(BORDER)).h(px(2.)).child(
                    div()
                        .h_full()
                        .w(relative(progress as f32 / 100.))
                        .bg(rgb(ACCENT)),
                ),
            );
        }
        let country = s.settings.exit_country.as_deref().unwrap_or("auto");
        let selected = COUNTRIES
            .iter()
            .find(|(code, _)| *code == country)
            .map(|(_, label)| label.to_string())
            .unwrap_or_else(|| country.to_uppercase());
        let mut body = column()
            .id("home")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                row()
                    .min_h(px(106.))
                    .flex_grow(1.)
                    .flex_shrink_0()
                    .px(px(24.))
                    .py(px(15.))
                    .child(status)
                    .child(self.power(cx)),
            )
            .child(rule())
            .child(
                control("country", self.can_pick_country(), cx, |v, cx| {
                    v.picking_country = true;
                    cx.notify();
                })
                .px(px(24.))
                .h(px(55.))
                .child(text("Exit country", 15., TEXT).flex_1())
                .child(text(
                    selected,
                    15.,
                    if self.can_pick_country() { TEXT } else { MUTED },
                ))
                .child(icon(DOWN, 16., MUTED)),
            )
            .child(rule())
            .child(
                control("details", true, cx, |v, cx| v.go(Page::Details, cx))
                    .px(px(24.))
                    .h(px(54.))
                    .child(text("Connection details", 15., TEXT).flex_1())
                    .child(icon(NEXT, 16., DIM)),
            );
        let mut foot = row()
            .flex_shrink_0()
            .min_h(px(42.))
            .py(px(10.))
            .px(px(24.))
            .bg(rgb(FOOT));
        if s.daemon_online && s.is_connected() && !s.verify_pending && !s.verified() {
            foot =
                foot.child(text("Check your exit with the Tor Project.", 13., DIM).flex_1())
                    .child(
                        control("retry", true, cx, |v, cx| v.send(AppCommand::Verify, cx))
                            .child(text("Retry check", 14., ACCENT)),
                    );
        } else if s.verified()
            && let Some(notice) = self.history.notice()
        {
            foot = foot.child(text(notice, 13., WARNING).flex_1());
        } else {
            let note = if !s.daemon_online {
                "Routing continues independently of this window."
            } else if s.is_armed() && self.tray_available && cfg!(target_os = "macos") {
                "Close to keep Tor running. Disconnect here or from the menu bar."
            } else if s.is_armed() && self.tray_available {
                "Close to keep Tor running. Disconnect here or from the tray."
            } else if s.is_armed() {
                "Closing this window leaves Tor running. Use Disconnect to stop."
            } else {
                "Connecting may interrupt calls and local network access."
            };
            foot = foot.child(text(note, 13., DIM).flex_1());
        }
        body = body.child(foot);
        body
    }

    fn picker(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let current = self
            .state
            .settings
            .exit_country
            .as_deref()
            .unwrap_or("auto");
        let mut list = column()
            .absolute()
            .right(px(18.))
            .top(px(55.))
            .w(px(202.))
            .p(px(5.))
            .bg(rgb(BUTTON))
            .border_1()
            .border_color(rgb(0x525853))
            .rounded(px(9.))
            .shadow_lg();
        for (code, name) in COUNTRIES {
            let selected = current == code;
            list = list.child(
                control(code, true, cx, move |v, cx| {
                    v.picking_country = false;
                    if !selected && v.can_pick_country() {
                        v.send(
                            AppCommand::SetCountry((code != "auto").then(|| code.into())),
                            cx,
                        );
                    }
                    cx.notify();
                })
                .h(px(33.))
                .px(px(10.))
                .rounded(px(5.))
                .child(text(name, 14., TEXT).flex_1())
                .when(selected, |d| d.child(icon(CHECK, 16., ACCENT))),
            );
        }
        if self.state.is_connected() {
            list = list.child(
                text("Changing restarts Tor", 12., DIM)
                    .px(px(10.))
                    .py(px(6.)),
            );
        }
        div()
            .absolute()
            .inset_0()
            .child(
                div()
                    .id("dismiss")
                    .size_full()
                    .occlude()
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.picking_country = false;
                        cx.notify();
                    })),
            )
            .child(list.occlude())
    }

    fn details(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = &self.state;
        let checked = s.verify.as_ref().map(|v| v.ip.as_str());
        let can_check = s.daemon_online
            && (s.is_connected() || s.is_disconnected())
            && !s.verify_pending
            && !self.history.checking
            && !self.history.retry
            && s.pending_action.is_none();
        let wait = s.newnym_cooldown_secs(now_ms());
        let can_change = can_check && s.is_connected() && wait == 0;
        let ip = if s.verify_pending {
            "Checking…"
        } else {
            checked.unwrap_or("Unchecked")
        };
        let ip_label = if s.verified() {
            "Verified exit IP"
        } else {
            "Public IP"
        };
        let mut body = column()
            .id("details-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(data_row(ip_label, ip.to_string()))
            .when(s.verified(), |b| {
                b.child(data_row(
                    "DNS resolver",
                    if self.history.checking {
                        "Checking…".into()
                    } else {
                        self.history
                            .entries
                            .last()
                            .and_then(|e| e.dns)
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| "Unknown".into())
                    },
                ))
            })
            .child(
                row()
                    .px(px(24.))
                    .h(px(40.))
                    .flex_shrink_0()
                    .gap(px(24.))
                    .child(link("verify", "Check IP", can_check, cx, |v, cx| {
                        v.send(AppCommand::Verify, cx)
                    }))
                    .when(s.is_connected() && s.daemon_online, |r| {
                        r.child(link(
                            "identity",
                            if wait > 0 {
                                format!("New identity in {wait}s")
                            } else {
                                "New identity".into()
                            },
                            can_change,
                            cx,
                            |v, cx| {
                                v.history.reset();
                                v.send(AppCommand::NewIdentity, cx)
                            },
                        ))
                    }),
            )
            .child(rule());
        body = body
            .child(
                row()
                    .h(px(46.))
                    .flex_shrink_0()
                    .px(px(24.))
                    .justify_between()
                    .child(link("log", "Activity log", true, cx, |v, cx| {
                        v.go(Page::Log, cx)
                    }))
                    .child(link("history", "Address history", true, cx, |v, cx| {
                        v.go(Page::History, cx)
                    })),
            )
            .child(rule());
        if let Some(since) = s.connected_since()
            && s.daemon_online
        {
            let elapsed = (now_ms() / 1000).saturating_sub(since);
            body = body
                .child(data_row(
                    "Connected for",
                    format!(
                        "{:02}:{:02}:{:02}",
                        elapsed / 3600,
                        elapsed / 60 % 60,
                        elapsed % 60
                    ),
                ))
                .child(
                    row()
                        .h(px(36.))
                        .px(px(24.))
                        .flex_shrink_0()
                        .justify_between()
                        .child(text(format!("↓  {}", rate(s.down_rate)), 14., TEXT))
                        .child(text(format!("↑  {}", rate(s.up_rate)), 14., TEXT)),
                )
                .when(cfg!(target_os = "linux"), |body| {
                    body.child(data_row(
                        "Circuits",
                        format!(
                            "{}  ·  {} packets blocked",
                            s.stats.circuits, s.stats.blocked_packets
                        ),
                    ))
                })
                .child(rule());
        } else {
            body=body.child(text("Checking while Tor is off shares your regular IP with check.torproject.org.",13.,DIM).px(px(24.)).py(px(14.)).flex_shrink_0()).child(rule());
        }
        body
    }

    fn addresses(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let h = &self.history;
        let mut list = column()
            .id("addresses")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        if h.storage_error {
            list = list.child(
                text("Couldn’t read or save local address history.", 13., ERROR)
                    .px(px(24.))
                    .py(px(9.)),
            );
        }
        if h.entries.is_empty() {
            return list.child(
                text(
                    "Verified Tor exits and DNS resolvers will appear here.",
                    14.,
                    DIM,
                )
                .p(px(24.)),
            );
        }
        list = list.child(
            row()
                .h(px(42.))
                .flex_shrink_0()
                .px(px(24.))
                .justify_between()
                .child(text(
                    format!("Saved locally · {}", h.entries.len()),
                    13.,
                    DIM,
                ))
                .child(link(
                    "clear",
                    if h.confirm_clear {
                        "Confirm clear"
                    } else {
                        "Clear history"
                    },
                    !h.checking,
                    cx,
                    |v, cx| {
                        if v.history.confirm_clear {
                            v.history.clear()
                        } else {
                            v.history.confirm_clear = true
                        }
                        cx.notify();
                    },
                )),
        );
        for (i, e) in h.entries.iter().rev().take(h.visible).enumerate() {
            let time = jiff::Timestamp::from_millisecond(e.at as i64)
                .map(|t| {
                    t.to_zoned(jiff::tz::TimeZone::system())
                        .strftime("%b %d, %Y · %H:%M")
                        .to_string()
                })
                .unwrap_or_default();
            let checking = i == 0 && h.checking && self.state.verified();
            let dns = e
                .dns
                .map(|a| a.to_string())
                .unwrap_or_else(|| "Unknown".into());
            let result = if checking {
                "Checking…"
            } else {
                e.outcome.description()
            };
            let color = if checking || e.outcome == super::history::Outcome::Fresh {
                DIM
            } else {
                WARNING
            };
            list = list.child(rule()).child(
                column()
                    .px(px(24.))
                    .py(px(12.))
                    .gap(px(4.))
                    .flex_shrink_0()
                    .child(
                        row()
                            .justify_between()
                            .child(text(time, 12., DIM))
                            .child(text(result, 12., color)),
                    )
                    .child(text(format!("Exit   {}", e.ip), 14., TEXT))
                    .child(text(format!("DNS   {dns}"), 14., TEXT)),
            );
        }
        list.when(h.entries.len() > h.visible, |l| {
            l.child(row().px(px(24.)).child(link(
                "older",
                "Show older checks",
                true,
                cx,
                |v, cx| {
                    v.history.visible += 30;
                    cx.notify();
                },
            )))
        })
    }

    fn preferences(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = &self.state.settings;
        let mut body = column()
            .id("preferences")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(control("fresh",true,cx,|v,cx| {v.history.toggle();cx.notify();})
                .min_h(px(51.)).px(px(24.))
                .child(text("Avoid previous exit IPs and DNS",15.,TEXT).flex_1())
                .child(toggle(self.history.enabled)))
            .child(text("For new connections and identities, try twice more if an address repeats or DNS is unknown. Stay on Tor with a warning if needed.",13.,DIM).px(px(24.)).pb(px(12.)).flex_shrink_0())
            .child(rule());
        for (id, label, on, patch) in [
            (
                "reconnect",
                "Reconnect if Tor drops",
                s.auto_reconnect,
                SettingsPatch {
                    auto_reconnect: Some(!s.auto_reconnect),
                    ..Default::default()
                },
            ),
            (
                "boot",
                "Connect when the service starts",
                s.auto_connect,
                SettingsPatch {
                    auto_connect: Some(!s.auto_connect),
                    ..Default::default()
                },
            ),
            #[cfg(target_os = "linux")]
            (
                "dhcp",
                "Allow DHCP lease renewal",
                s.allow_dhcp,
                SettingsPatch {
                    allow_dhcp: Some(!s.allow_dhcp),
                    ..Default::default()
                },
            ),
        ] {
            body = body
                .child(
                    control(
                        id,
                        self.state.daemon_online && self.state.pending_action.is_none(),
                        cx,
                        move |v, cx| v.send(AppCommand::SetSettings(patch.clone()), cx),
                    )
                    .min_h(px(51.))
                    .px(px(24.))
                    .child(text(label, 15., TEXT).flex_1())
                    .child(toggle(on)),
                )
                .child(rule());
        }
        let note = if cfg!(target_os = "linux") {
            "Tor routes TCP and supported DNS requests. IPv6, most UDP and local network access are blocked. Sites can still use your device’s location if you allow it."
        } else {
            "Tor routes TCP and supported DNS requests. Other VPNs, existing connections and local traffic may bypass Tor. If the tunnel stops, your regular connection may resume."
        };
        body.child(text(note, 13., DIM).px(px(24.)).py(px(14.)).flex_shrink_0())
    }

    fn activity(&self) -> impl IntoElement {
        let mut log = column()
            .id("activity")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(px(24.))
            .py(px(14.))
            .gap(px(12.));
        if self.state.logs.is_empty() {
            log = log.child(text("No recent activity", 14., DIM));
        }
        for entry in self.state.logs.iter().rev() {
            let color = match entry.level {
                LogLevel::Info => TEXT,
                LogLevel::Warn => WARNING,
                LogLevel::Error => ERROR,
            };
            log = log.child(text(entry.message.clone(), 13., color).flex_shrink_0());
        }
        log
    }
}

impl Render for Dashboard {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = column()
            .relative()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(self.header(cx));
        if let Some(toast) = &self.state.toast
            && toast.kind == ToastKind::Error
        {
            root = root.child(
                text(toast.message.clone(), 13., ERROR)
                    .px(px(24.))
                    .py(px(6.))
                    .max_h(px(60.))
                    .overflow_hidden()
                    .flex_shrink_0(),
            );
        }
        root = match self.page {
            Page::Home => root.child(self.home(cx)),
            Page::Details => root.child(self.details(cx)),
            Page::Settings => root.child(self.preferences(cx)),
            Page::Log => root.child(self.activity()),
            Page::History => root.child(self.addresses(cx)),
        };
        if self.picking_country {
            root = root.child(self.picker(cx));
        }
        root
    }
}

fn row() -> gpui::Div {
    div().flex().items_center().gap(px(9.))
}
fn toggle(on: bool) -> gpui::Div {
    row()
        .w(px(36.))
        .h(px(21.))
        .px(px(3.))
        .rounded_full()
        .bg(rgb(if on { ACCENT } else { 0x606561 }))
        .when(on, |d| d.justify_end())
        .child(
            div()
                .size(px(15.))
                .rounded_full()
                .bg(rgb(if on { INK } else { TEXT })),
        )
}
fn column() -> gpui::Div {
    div().flex().flex_col()
}
fn rule() -> gpui::Div {
    div().mx(px(24.)).h(px(1.)).flex_shrink_0().bg(rgb(BORDER))
}
fn text(label: impl Into<SharedString>, size: f32, color: u32) -> gpui::Div {
    div()
        .text_size(px(size))
        .line_height(px((size * 1.32).round()))
        .text_color(rgb(color))
        .child(label.into())
}
fn icon(data: &'static [u8], size: f32, color: u32) -> impl IntoElement {
    svg()
        .data(data)
        .size(px(size))
        .flex_shrink_0()
        .text_color(rgb(color))
}
fn control(
    id: &'static str,
    enabled: bool,
    cx: &mut Context<Dashboard>,
    action: impl Fn(&mut Dashboard, &mut Context<Dashboard>) + 'static,
) -> gpui::Stateful<gpui::Div> {
    row().id(id).flex_shrink_0().when(enabled, |b| {
        b.cursor_pointer()
            .hover(|h| h.bg(rgb(HOVER)))
            .on_click(cx.listener(move |v, _, _, cx| action(v, cx)))
    })
}
fn link(
    id: &'static str,
    label: impl Into<SharedString>,
    enabled: bool,
    cx: &mut Context<Dashboard>,
    action: impl Fn(&mut Dashboard, &mut Context<Dashboard>) + 'static,
) -> impl IntoElement {
    control(id, enabled, cx, action).h(px(32.)).child(text(
        label,
        14.,
        if enabled { ACCENT } else { MUTED },
    ))
}
fn data_row(label: &'static str, value: String) -> impl IntoElement {
    row()
        .min_h(px(44.))
        .flex_shrink_0()
        .px(px(24.))
        .child(text(label, 14., DIM).flex_1())
        .child(text(value, 14., TEXT))
}
fn rate(value: f32) -> String {
    if value < 1024. {
        format!("{value:.0} B/s")
    } else if value < 1048576. {
        format!("{:.1} KB/s", value / 1024.)
    } else {
        format!("{:.2} MB/s", value / 1048576.)
    }
}
