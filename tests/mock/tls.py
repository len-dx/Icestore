"""The server side of TLS with a shared key, like the device's tunnel."""

import hashlib
import os
import struct

from icestore.device import tlspsk
from icestore.device.tlspsk import CHANGE, FINISHED, HANDSHAKE, VERSION, Reader, Writer, message, plain_record, prf


def accept(sock, psk, suite=0x00AF, before_done=b"", finished=None):
    reader, writer = Reader(sock), Writer(sock)
    _, hello = reader.record()
    client_random, server_random = hello[6:38], os.urandom(32)
    answer = message(tlspsk.SERVER_HELLO, VERSION + server_random + b"\0" + struct.pack(">HB", suite, 0))
    done = message(tlspsk.SERVER_DONE, b"")
    writer.send(before_done + plain_record(HANDSHAKE, answer[:9]) + plain_record(HANDSHAKE, answer[9:] + done))
    _, exchange = reader.record()
    talk = hello + answer + done + exchange
    name = tlspsk.SUITES[suite][2]
    master, from_client, to_client = tlspsk.derive(suite, psk, client_random, server_random)
    assert reader.record()[0] == CHANGE
    reader.keys = from_client
    _, theirs = reader.record()
    assert theirs == message(FINISHED, prf(name, master, b"client finished", hashlib.new(name, talk).digest(), 12))
    ours = message(FINISHED, prf(name, master, b"server finished", hashlib.new(name, talk + theirs).digest(), 12))
    writer.send(plain_record(CHANGE, b"\1") + to_client.seal(HANDSHAKE, finished or ours))
    writer.keys = to_client
    return reader, writer
