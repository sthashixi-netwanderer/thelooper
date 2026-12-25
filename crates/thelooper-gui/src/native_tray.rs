//! GPUI pumps AppKit / Win32 messages on the main thread. Keep native objects
//! there, attached to the long-lived dashboard rather than an individual window.
use super::{
    Dashboard,
    tray::{Indicator, Request, TrayState},
};
use async_channel::Sender;
use gpui::{App, Entity};
use std::sync::Arc;
use tray_icon::{
    Icon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

#[cfg(target_os = "macos")]
pub use super::tray_macos::claim_instance;

/// A session-local auto-reset event doubles as the instance claim and Show
/// signal. Windows releases it on process exit, including after a crash.
#[cfg(windows)]
pub fn claim_instance(
    requests: Sender<Request>,
    demo: bool,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    use std::{
        io,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0},
        System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject},
    };
    let name = if demo {
        r"Local\org.thelooper.Demo.Show"
    } else {
        r"Local\org.thelooper.Desktop.Show"
    };
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: name is terminated and remains valid for this call; null uses
    // the caller's default security descriptor. Read last error immediately.
    let raw = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
    let error = unsafe { GetLastError() };
    if raw.is_null() {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // SAFETY: CreateEventW returned an owned, non-null event handle. It stays
    // alive for the signal below or moves into the sole waiting thread.
    let event = unsafe { OwnedHandle::from_raw_handle(raw) };
    if error == ERROR_ALREADY_EXISTS {
        if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(None);
    }
    std::thread::Builder::new()
        .name("launcher".into())
        .spawn(move || {
            while unsafe { WaitForSingleObject(event.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0 {
                if requests.try_send(Request::Show).is_err() {
                    break;
                }
            }
        })
        .map(Some)
}

fn icon(indicator: Indicator) -> Result<Icon, Box<dyn std::error::Error>> {
    let image = image::load_from_memory(indicator.png())?.into_rgba8();
    let (w, h) = image.dimensions();
    Ok(Icon::from_rgba(image.into_raw(), w, h)?)
}

pub fn start(view: &Entity<Dashboard>, requests: Sender<Request>, cx: &mut App) {
    let result = install(view, requests.clone(), cx);
    let _ = requests.try_send(Request::Available(result.is_ok()));
    if let Err(e) = result {
        eprintln!("No system tray: {e}");
    }
}

fn install(
    view: &Entity<Dashboard>,
    requests: Sender<Request>,
    cx: &mut App,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut last = view.read(cx).tray_state();
    let title = if view.read(cx).demo {
        "TheLooper Demo"
    } else {
        "TheLooper"
    };
    let label = move |s: &TrayState| format!("{title} · {}", s.label);
    let status = MenuItem::new(label(&last), false, None);
    let connect = MenuItem::new("Connect", last.action == Some(Request::Connect), None);
    let disconnect = MenuItem::new("Disconnect", last.action == Some(Request::Disconnect), None);
    let show = MenuItem::new("Show TheLooper", true, None);
    let quit = MenuItem::new("Quit TheLooper", true, None);
    let menu = Menu::with_items(&[
        &status,
        &PredefinedMenuItem::separator(),
        &connect,
        &disconnect,
        &show,
        &PredefinedMenuItem::separator(),
        &quit,
    ])?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon(last.indicator)?)
        .with_tooltip(label(&last))
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(cfg!(target_os = "macos"))
        .build()?;

    // Keep distinct IDs so an old Connect event can never become Disconnect.
    let actions = [
        (connect.id().clone(), Request::Connect),
        (disconnect.id().clone(), Request::Disconnect),
        (show.id().clone(), Request::Show),
        (quit.id().clone(), Request::Quit),
    ];
    let menu_requests = requests.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event| {
        if let Some((_, action)) = actions.iter().find(|(id, _)| id == event.id()) {
            let _ = menu_requests.try_send(*action);
        }
    })));
    // Consume pointer events on both platforms; otherwise tray-icon queues
    // them indefinitely. On macOS a click opens the menu instead.
    TrayIconEvent::set_event_handler(Some(move |event| {
        if cfg!(windows)
            && matches!(
                event,
                TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                }
            )
        {
            let _ = requests.try_send(Request::Show);
        }
    }));

    cx.observe(view, move |view, cx| {
        let next = view.read(cx).tray_state();
        if next.action != last.action {
            connect.set_enabled(next.action == Some(Request::Connect));
            disconnect.set_enabled(next.action == Some(Request::Disconnect));
            last.action = next.action;
        }
        // Track each successful update separately so a shell restart or a
        // transient error retries on the next notification, even if idle.
        if next.label != last.label {
            let text = label(&next);
            status.set_text(&text);
            match tray.set_tooltip(Some(text)) {
                Ok(()) => last.label = next.label,
                Err(e) => eprintln!("Could not update tray tooltip: {e}"),
            }
        }
        if next.indicator != last.indicator {
            match icon(next.indicator)
                .and_then(|icon| tray.set_icon(Some(icon)).map_err(Into::into))
            {
                Ok(()) => last.indicator = next.indicator,
                Err(e) => eprintln!("Could not update tray icon: {e}"),
            }
        }
    })
    .detach();
    Ok(())
}
