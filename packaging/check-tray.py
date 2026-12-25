#!/usr/bin/python
"""Test the installed demo on an isolated X display and session bus."""
import os
from pathlib import Path
import subprocess
import sys
import time

import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
from Xlib import X, display, protocol

WATCHER = 'org.kde.StatusNotifierWatcher'
ITEM = 'org.kde.StatusNotifierItem'


class Panel(dbus.service.Object):
    registrations = []

    @dbus.service.method(WATCHER, in_signature='s', out_signature='')
    def RegisterStatusNotifierItem(self, name):
        self.registrations.append(str(name))

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature='ss', out_signature='v')
    def Get(self, interface, prop):
        assert (interface, prop) == (WATCHER, 'IsStatusNotifierHostRegistered')
        return dbus.Boolean(True)

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature='s', out_signature='a{sv}')
    def GetAll(self, interface):
        return {'IsStatusNotifierHostRegistered': self.Get(interface, 'IsStatusNotifierHostRegistered')}


def wait(check, timeout=12):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        GLib.MainContext.default().iteration(False)
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError(f'Timeout: {check}')


def test(app):
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName(WATCHER, bus, do_not_queue=True)
    panel = Panel(name, '/StatusNotifierWatcher')
    x = display.Display()

    def windows():
        return [w for w in x.screen().root.query_tree().children
                if w.get_wm_class() == ('thelooper', 'thelooper')]

    def close():
        window, = windows()
        window.send_event(protocol.event.ClientMessage(
            window=window, client_type=x.intern_atom('WM_PROTOCOLS'),
            data=(32, [x.intern_atom('WM_DELETE_WINDOW'), X.CurrentTime, 0, 0, 0])))
        x.sync()
        wait(lambda: not windows())
        assert process.poll() is None

    process = subprocess.Popen(app)
    try:
        wait(lambda: panel.registrations)
        service, = panel.registrations
        item = bus.get_object(service, '/StatusNotifierItem')
        props = dbus.Interface(item, dbus.PROPERTIES_IFACE)
        menu = dbus.Interface(bus.get_object(service, '/MenuBar'), 'com.canonical.dbusmenu')

        def entries():
            _, (_, _, children) = menu.GetLayout(0, -1, [])
            return {str(p['label']): i for i, p, _ in children
                    if 'label' in p and p.get('visible', True) and p.get('enabled', True)}

        def tap(label):
            menu.Event(entries()[label], 'clicked', dbus.Int32(0, variant_level=1), 0)

        def state(text, action):
            wait(lambda: text in props.Get(ITEM, 'ToolTip')[3] and action in entries())
            assert len(entries().keys() & {'Connect', 'Disconnect'}) == 1
            width, height, pixels = props.Get(ITEM, 'IconPixmap', byte_arrays=True)[0]
            assert (width, height, len(pixels)) == (48, 48, 48 * 48 * 4)
            print('Tray:', text, action, flush=True)
            return bytes(pixels)

        window, = wait(windows)
        icon = window.get_full_property(x.intern_atom('_NET_WM_ICON'), X.AnyPropertyType)
        assert list(icon.value[:2]) == [128, 128] and len(icon.value) == 128 * 128 + 2
        verified = state('Tor verified', 'Disconnect')
        close()
        tap('Disconnect')
        idle = state('Tor is off', 'Connect')
        assert not windows()
        tap('Connect')
        pending = state('Connecting', 'Disconnect')
        assert len({verified, idle, pending}) == 3
        assert state('Tor verified', 'Disconnect') == verified
        assert not windows()
        dbus.Interface(item, ITEM).Activate(0, 0)
        wait(windows)
        close()
        subprocess.run(app, check=True, timeout=5)
        window, = wait(windows)
        assert len(panel.registrations) == 1
        tap('Show TheLooper')
        time.sleep(0.5)
        assert windows() == [window]
        subprocess.run(['xdotool', 'mousemove', '--window', str(window.id), '405', '103',
                        'sleep', '0.25', 'click', '1'], check=True)
        assert state('Tor is off', 'Connect') == idle
        close()
        tap('Quit TheLooper')
        assert process.wait(timeout=5) == 0
        print('Window icon, close, background controls, activate, relaunch, window sync and quit passed')
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)


if __name__ == '__main__':
    if sys.argv[1:] != ['--isolated']:
        os.environ.pop('WAYLAND_DISPLAY', None)
        config = Path(__file__).with_name('test-bus.conf')
        os.execlp('xvfb-run', 'xvfb-run', '-a', 'dbus-run-session', f'--config-file={config}', '--',
                  sys.executable, __file__, '--isolated')
    data = Path(os.getenv('XDG_DATA_HOME', Path.home() / '.local/share'))
    test([data / 'thelooper/thelooper-gui', '--demo'])
