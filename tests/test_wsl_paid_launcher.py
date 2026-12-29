"""Tests for wsl_paid_launcher.BridgeClients with real socket pairs."""

import pathlib
import queue
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

import wsl_paid_launcher as w  # noqa: E402

PEER_TIMEOUT = 1.0
POLL_TOTAL = 2.0


def poll_until(pred, timeout=POLL_TOTAL, interval=0.01):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


class BridgeClientsSocketTest(unittest.TestCase):
    def setUp(self):
        self.frames = queue.Queue()
        self.bridge = w.BridgeClients(
            lambda cid, kind, data=b"": self.frames.put((cid, kind, data))
        )
        self.addCleanup(self.bridge.close_all)

    def expect(self, conn_id, kind, data=b""):
        self.assertEqual(self.frames.get(timeout=POLL_TOTAL), (conn_id, kind, data))

    def pair(self):
        bridge_sock, peer_sock = socket.socketpair()
        peer_sock.settimeout(PEER_TIMEOUT)  # short timeouts on peer side only
        self.addCleanup(peer_sock.close)
        return bridge_sock, peer_sock

    def test_half_close_peer_first(self):
        bridge_sock, peer = self.pair()
        self.bridge.add(1, bridge_sock)
        self.expect(1, w.KIND_OPEN)

        peer.shutdown(socket.SHUT_WR)
        self.expect(1, w.KIND_EOF)
        self.bridge.deliver(1, w.KIND_DATA, b"pong")
        self.bridge.deliver(1, w.KIND_EOF)

        with peer.makefile("rb") as reader:
            self.assertEqual(reader.read(), b"pong")
        self.assertEqual(peer.recv(1), b"")
        self.assertTrue(poll_until(lambda: 1 not in self.bridge.conns),
                        "conn 1 not removed from conns after full close")

    def test_half_close_local_first(self):
        bridge_sock, peer = self.pair()
        self.bridge.add(2, bridge_sock)
        self.expect(2, w.KIND_OPEN)

        # local side half-closes first
        self.bridge.deliver(2, w.KIND_EOF)
        self.assertEqual(peer.recv(1), b"")
        peer.sendall(b"x")
        self.expect(2, w.KIND_DATA, b"x")

        peer.shutdown(socket.SHUT_WR)
        self.expect(2, w.KIND_EOF)
        self.assertTrue(poll_until(lambda: 2 not in self.bridge.conns),
                        "conn 2 not removed from conns after full close")

    def test_saturated_conn_does_not_block_independent_conn(self):
        slow_bridge, _slow_peer = self.pair()
        fast_bridge, fast_peer = self.pair()
        slow_bridge.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)

        release = threading.Event()
        blocked = threading.Event()
        frames = queue.Queue()

        def send(conn_id, kind, payload=b""):
            if kind == w.KIND_CLOSE:
                blocked.set()
                release.wait(5.0)          # stuck reverse pipe
            frames.put((conn_id, kind))

        def expect(conn_id, kind):
            self.assertEqual(frames.get(timeout=2.0), (conn_id, kind))

        self.bridge = w.BridgeClients(send)
        self.addCleanup(self.bridge.close_all)
        self.addCleanup(release.set)
        self.bridge.add(3, slow_bridge)
        expect(3, w.KIND_OPEN)
        self.bridge.add(4, fast_bridge)
        expect(4, w.KIND_OPEN)

        done = threading.Event()

        def flood():
            try:
                for _ in range(80):  # >64 x 32 KiB, peer never reads
                    self.bridge.deliver(3, w.KIND_DATA, b"X" * (32 * 1024))
            finally:
                done.set()

        threading.Thread(target=flood, daemon=True).start()
        self.assertTrue(done.wait(2.0),
                        "deliver() blocked on saturated connection")
        self.assertTrue(blocked.wait(2.0),
                        "CLOSE notify never reached the write worker")

        # second client keeps receiving while the CLOSE send is blocked
        self.bridge.deliver(4, w.KIND_DATA, b"ok")
        with fast_peer.makefile("rb") as reader:
            self.assertEqual(reader.read(2), b"ok")

        release.set()
        expect(3, w.KIND_CLOSE)
        self.assertNotIn(3, self.bridge.conns)

    def test_close_after_response_drains_already_queued_bytes(self):
        local, peer = self.pair()
        local.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        self.bridge.add(8, local)
        self.expect(8, w.KIND_OPEN)
        chunk = b"x" * (128 * 1024)
        for _ in range(5):
            self.bridge.deliver(8, w.KIND_DATA, chunk)
        self.bridge.deliver(8, w.KIND_CLOSE)
        with peer.makefile("rb") as reader:
            for _ in range(5):
                time.sleep(0.25)
                self.assertEqual(reader.read(len(chunk)), chunk)
            self.assertEqual(reader.read(), b"")

    def test_slow_consumer_receives_whole_transfer(self):
        # Echo frames back through the same bridge, including batch acknowledgements.
        def loopback(cid, kind, data=b""):
            if kind != w.KIND_OPEN:
                clients.deliver(cid, kind, data)

        clients = w.BridgeClients(loopback, flow=True)
        self.addCleanup(clients.close_all)
        local, peer = self.pair()
        local.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        peer.settimeout(10)
        clients.add(7, local)
        blob = bytes(range(256)) * (10 * 1024 * 1024 // 256)

        def upload():
            peer.sendall(blob)
            peer.shutdown(socket.SHUT_WR)

        sender = threading.Thread(target=upload, daemon=True)
        sender.start()
        with peer.makefile("rb") as reader:
            self.assertTrue(reader.read() == blob, "incomplete transfer")
        sender.join(timeout=2)
        self.assertFalse(sender.is_alive())
        self.assertTrue(poll_until(lambda: not clients.conns))

    def test_close_all_empties_map(self):
        s1, p1 = self.pair()
        s2, p2 = self.pair()
        self.bridge.add(5, s1)
        self.expect(5, w.KIND_OPEN)
        self.bridge.add(6, s2)
        self.expect(6, w.KIND_OPEN)

        self.bridge.close_all()
        self.assertTrue(poll_until(lambda: not self.bridge.conns),
                        "conns not empty after close_all")
        self.assertEqual(p1.recv(1), b"")
        self.assertEqual(p2.recv(1), b"")


if __name__ == "__main__":
    unittest.main()
