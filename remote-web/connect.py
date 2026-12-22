"""Passes a connection link (stdin) to the running RustDesk client. Runs as the technician's Unix user."""
import sys
import time

from jeepney import DBusAddress, MessageType, new_method_call
from jeepney.io.blocking import open_dbus_connection

link = sys.stdin.read()
address = DBusAddress("/dbus", bus_name="org.rustdesk.rustdesk", interface="org.rustdesk.rustdesk")
with open_dbus_connection(bus="SESSION") as bus:
    for _ in range(100):
        reply = bus.send_and_get_reply(new_method_call(address, "NewConnection", "s", (link,)), timeout=10)
        if reply.header.message_type is MessageType.method_return:
            sys.exit(0)
        time.sleep(0.3)
sys.exit("the RustDesk client does not answer")
