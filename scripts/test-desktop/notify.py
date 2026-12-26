"""Posts the fallback notification and prints {"token": ...} when it is clicked.

The server sends ActivationToken and ActionInvoked only to the connection that
posted the notification, so this process stays alive until the click. Closing
its stdin withdraws the notification.
"""

import json
import sys

from gi.repository import Gio, GLib

NAME = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"

bus = Gio.bus_get_sync(Gio.BusType.SESSION)
loop = GLib.MainLoop()
state = {"id": None, "token": None, "clicked": False}


def on_signal(_bus, _sender, _path, _iface, signal, params):
    values = params.unpack()
    print("notify signal", signal, file=sys.stderr)
    if values[0] != state["id"]:
        return
    if signal == "ActivationToken":
        state["token"] = values[1]
    elif signal == "ActionInvoked":
        state["clicked"] = True
        loop.quit()
    elif signal == "NotificationClosed":
        loop.quit()


bus.signal_subscribe(None, NAME, None, PATH, None, Gio.DBusSignalFlags.NONE, on_signal)
(state["id"],) = bus.call_sync(
    NAME, PATH, NAME, "Notify",
    GLib.Variant("(susssasa{sv}i)", (
        "Voult", 0, "", "Unlock Voult", "Click to open the unlock window.",
        ["default", "Unlock"], {"urgency": GLib.Variant("y", 2)}, 0,
    )),
    None, Gio.DBusCallFlags.NONE, 5000, None,
).unpack()


def withdraw(*_):
    bus.call_sync(NAME, PATH, NAME, "CloseNotification", GLib.Variant("(u)", (state["id"],)),
                  None, Gio.DBusCallFlags.NONE, 5000, None)
    loop.quit()
    return False


GLib.io_add_watch(sys.stdin.fileno(), GLib.PRIORITY_DEFAULT, GLib.IOCondition.HUP, withdraw)
GLib.timeout_add_seconds(60, withdraw)
loop.run()
if not state["clicked"]:
    sys.exit(1)
print(json.dumps({"token": state["token"]}))
