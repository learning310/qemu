#!/usr/bin/env python3
#
# Regression tests for Remote Port protocol and PCI/MMIO device handling.
#
# SPDX-License-Identifier: GPL-2.0-or-later

import json
import os
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time

from qemu_test import QemuSystemTest


RP_CMD_NOP = 0
RP_CMD_HELLO = 1
RP_CMD_READ = 3
RP_CMD_WRITE = 4
RP_CMD_INTERRUPT = 5
RP_CMD_SYNC = 6

RP_PKT_FLAGS_RESPONSE = 1 << 1
RP_PKT_FLAGS_POSTED = 1 << 2

CAP_BUSACCESS_EXT_BASE = 1
CAP_BUSACCESS_EXT_BYTE_EN = 2
CAP_WIRE_POSTED_UPDATES = 3

RP_BUS_ATTR_EXT_BASE = 1 << 2
RP_BUS_ATTR_PHYS_ADDR = 1 << 3
RP_BUS_ATTR_IO_ACCESS = 1 << 4
RP_RESP_OK = 0x0
RP_RESP_BUS_GENERIC_ERROR = 0x1
RP_RESP_ADDR_ERROR = 0x2

RP_PCI_DEV_CONFIG = 0
RP_PCI_DEV_IRQ = 1
RP_PCI_DEV_MSG = 2
RP_PCI_DEV_DMA = 3
RP_PCI_DEV_BAR_BASE = 10

PCI_CAP_ID_MSI = 0x05
PCI_CAP_ID_EXP = 0x10
PCI_CAP_ID_MSIX = 0x11


def _send_hello(conn, caps_list=(CAP_BUSACCESS_EXT_BASE,
                                   CAP_BUSACCESS_EXT_BYTE_EN,
                                   CAP_WIRE_POSTED_UPDATES), pkt_id=1):
    caps = struct.pack(f">{len(caps_list)}I", *caps_list)
    body = struct.pack(">HHIHH", 4, 3, 20 + len(caps), len(caps_list), 0) + caps
    conn.sendall(struct.pack(">5I", RP_CMD_HELLO, len(body), pkt_id, 0, 0) +
                 body)


def _recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_pkt(conn):
    hdr = _recv_exact(conn, 20)
    if not hdr:
        return None
    cmd, length, pkt_id, flags, dev = struct.unpack(">5I", hdr)
    body = _recv_exact(conn, length) if length else b""
    return (cmd, length, pkt_id, flags, dev, body)


def _pack_busaccess_ext(cmd, pkt_id, flags, dev, addr, length,
                        stream_width=None, attrs=RP_BUS_ATTR_EXT_BASE,
                        data=b"", byte_en=b"", ts=0, width=0, master_id=0):
    if stream_width is None:
        stream_width = length
    data_offset = 80
    byte_en_offset = 80 + len(data)
    body = struct.pack(
        ">QQQIIIHHIIIII",
        ts,
        attrs | RP_BUS_ATTR_EXT_BASE,
        addr,
        length,
        width,
        stream_width,
        master_id & 0xffff,
        (master_id >> 16) & 0xffff,
        (master_id >> 32) & 0xffffffff,
        data_offset,
        0,
        byte_en_offset,
        len(byte_en),
    ) + data + byte_en
    return struct.pack(">5I", cmd, len(body), pkt_id, flags, dev) + body


def _unpack_busaccess_ext(body):
    (ts, attrs, addr, alen, width, sw, _mid0, _mid1, _mid2,
     data_off, _next_off, be_off, be_len) = struct.unpack(">QQQIIIHHIIIII",
                                                          body[:60])
    data = body[data_off - 20:data_off - 20 + alen] if alen else b""
    be = body[be_off - 20:be_off - 20 + be_len] if be_len else b""
    return ts, attrs, addr, alen, width, sw, data, be


def _pack_interrupt(pkt_id, flags, dev, line, val, vector=0, ts=0):
    body = struct.pack(">QQIB", ts, vector, line, val)
    return struct.pack(">5I", RP_CMD_INTERRUPT, len(body), pkt_id, flags,
                       dev) + body


def _pack_sync(pkt_id, flags, dev, ts):
    body = struct.pack(">Q", ts)
    return struct.pack(">5I", RP_CMD_SYNC, len(body), pkt_id, flags, dev) + body


class _QTestClient:
    def __init__(self, conn):
        self._conn = conn
        self._f = conn.makefile("rwb", buffering=0)

    def cmd(self, line):
        self._f.write((line + "\n").encode())
        resp = self._f.readline().decode().strip()
        if not resp.startswith("OK"):
            raise AssertionError(f"qtest command {line!r} failed: {resp!r}")
        return resp

    def readb(self, addr):
        return int(self.cmd(f"readb 0x{addr:x}").split()[1], 16)

    def readw(self, addr):
        return int(self.cmd(f"readw 0x{addr:x}").split()[1], 16)

    def readl(self, addr):
        return int(self.cmd(f"readl 0x{addr:x}").split()[1], 16)

    def readq(self, addr):
        return int(self.cmd(f"readq 0x{addr:x}").split()[1], 16)

    def writeb(self, addr, val):
        self.cmd(f"writeb 0x{addr:x} 0x{val:x}")

    def writew(self, addr, val):
        self.cmd(f"writew 0x{addr:x} 0x{val:x}")

    def writel(self, addr, val):
        self.cmd(f"writel 0x{addr:x} 0x{val:x}")

    def writeq(self, addr, val):
        self.cmd(f"writeq 0x{addr:x} 0x{val:x}")

    def inl(self, port):
        return int(self.cmd(f"inl 0x{port:x}").split()[1], 16)

    def outl(self, port, val):
        self.cmd(f"outl 0x{port:x} 0x{val:x}")

    def _pci_addr(self, bus, dev, func, offset):
        return (0x80000000 | (bus << 16) | (dev << 11) |
                (func << 8) | (offset & 0xfc))

    def pci_cfg_readl(self, bus, dev, func, offset):
        self.outl(0xcf8, self._pci_addr(bus, dev, func, offset))
        return self.inl(0xcfc)

    def pci_cfg_readw(self, bus, dev, func, offset):
        val = self.pci_cfg_readl(bus, dev, func, offset)
        return (val >> ((offset & 2) * 8)) & 0xffff

    def pci_cfg_readb(self, bus, dev, func, offset):
        val = self.pci_cfg_readl(bus, dev, func, offset)
        return (val >> ((offset & 3) * 8)) & 0xff

    def pci_cfg_writel(self, bus, dev, func, offset, val):
        self.outl(0xcf8, self._pci_addr(bus, dev, func, offset))
        self.outl(0xcfc, val & 0xffffffff)

    def pci_cfg_writew(self, bus, dev, func, offset, val):
        cur = self.pci_cfg_readl(bus, dev, func, offset)
        shift = (offset & 2) * 8
        cur = (cur & ~(0xffff << shift)) | ((val & 0xffff) << shift)
        self.pci_cfg_writel(bus, dev, func, offset, cur)

    def pci_cfg_writeb(self, bus, dev, func, offset, val):
        cur = self.pci_cfg_readl(bus, dev, func, offset)
        shift = (offset & 3) * 8
        cur = (cur & ~(0xff << shift)) | ((val & 0xff) << shift)
        self.pci_cfg_writel(bus, dev, func, offset, cur)

    def pci_find_cap(self, bus, dev, func, cap_id):
        status = self.pci_cfg_readw(bus, dev, func, 0x06)
        if not (status & 0x10):
            return None
        ptr = self.pci_cfg_readb(bus, dev, func, 0x34) & 0xfc
        seen = set()
        while ptr and ptr not in seen:
            seen.add(ptr)
            hdr = self.pci_cfg_readw(bus, dev, func, ptr)
            if (hdr & 0xff) == cap_id:
                return ptr
            ptr = (hdr >> 8) & 0xfc
        return None


class RemotePortTest(QemuSystemTest):
    def setUp(self):
        super().setUp()
        self._sock_tmpdir = tempfile.TemporaryDirectory(prefix="rp-test-")
        self.addCleanup(self._sock_tmpdir.cleanup)

    def _sock_path(self, name):
        return os.path.join(self._sock_tmpdir.name, name)

    def _run_with_peer(self, qemu_extra, peer_fn):
        sock_path = self._sock_path("rp.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)

        cmd = [
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ] + qemu_extra

        errors = []
        peer_done = threading.Event()
        release_conn = threading.Event()

        def server():
            conn = None
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                peer_fn(conn)
            except Exception as exc:
                errors.append(exc)
            finally:
                peer_done.set()
                release_conn.wait(timeout=5)
                if conn is not None:
                    conn.close()
                srv.close()
                if os.path.exists(sock_path):
                    os.unlink(sock_path)

        thread = threading.Thread(target=server)
        thread.start()
        time.sleep(0.15)
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        peer_done.wait(timeout=6)
        alive = proc.poll() is None
        if alive:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        release_conn.set()
        thread.join(timeout=6)
        self.assertEqual(errors, [])
        self.assertTrue(alive, f"QEMU exited early with code {proc.returncode}")

    def _assert_realize_error(self, qemu_extra, expected_substr,
                              machine="q35"):
        sock_path = self._sock_path(f"rp-err-{time.monotonic_ns()}.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        try:
            proc = subprocess.run([
                self.qemu_bin, "-M", machine, "-accel", "tcg",
                "-display", "none", "-nodefaults", "-S",
                "-chardev", f"socket,id=rpc,path={sock_path}",
                "-device", "remote-port,id=rp0,chrdev-id=rpc",
            ] + qemu_extra, capture_output=True, text=True, timeout=5,
                check=False)
        finally:
            srv.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(expected_substr, proc.stderr)

    def _run_with_qtest_and_peer(self, qemu_extra, qtest_fn, peer_fn,
                                 machine="q35",
                                 caps_list=(CAP_BUSACCESS_EXT_BASE,
                                            CAP_BUSACCESS_EXT_BYTE_EN,
                                            CAP_WIRE_POSTED_UPDATES)):
        rp_sock = self._sock_path(f"rp-qt-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock):
            if os.path.exists(path):
                os.unlink(path)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        errors = []
        hello_done = threading.Event()
        qtest_done = threading.Event()
        peer_done = threading.Event()
        shutdown_ev = threading.Event()

        def peer_thread():
            conn = None
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(4)
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_HELLO)
                _send_hello(conn, caps_list=caps_list)
                hello_done.set()
                peer_fn(conn)
                peer_done.set()
                shutdown_ev.wait(timeout=4)
            except Exception as exc:
                errors.append(("peer", exc))
                hello_done.set()
                peer_done.set()
            finally:
                if conn:
                    conn.close()
                rp_srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        def qtest_thread():
            conn = None
            qt = None
            try:
                qt_srv.settimeout(5)
                conn, _ = qt_srv.accept()
                conn.settimeout(4)
                self.assertTrue(hello_done.wait(timeout=4),
                                "Timed out waiting for RP hello")
                qt = _QTestClient(conn)
                qtest_fn(qt)
            except Exception as exc:
                errors.append(("qtest", exc))
            finally:
                qtest_done.set()
                if qt:
                    qt._f.close()
                if conn:
                    conn.close()
                qt_srv.close()
                if os.path.exists(qt_sock):
                    os.unlink(qt_sock)

        t_peer = threading.Thread(target=peer_thread)
        t_qt = threading.Thread(target=qtest_thread)
        t_peer.start()
        t_qt.start()

        cmd = [
            self.qemu_bin, "-M", machine, "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ] + qemu_extra
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE)
        t_qt.join(timeout=8)
        peer_done.wait(timeout=8)
        alive = proc.poll() is None
        if alive:
            proc.terminate()
            try:
                _, stderr_data = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_data = proc.communicate()
        else:
            _, stderr_data = proc.communicate()
        shutdown_ev.set()
        t_peer.join(timeout=4)

        self.assertEqual(
            errors, [],
            f"Errors: {errors}, stderr={stderr_data.decode(errors='replace')}",
        )
        self.assertTrue(
            alive,
            f"QEMU exited early with code {proc.returncode}: "
            f"{stderr_data.decode(errors='replace')}",
        )

    def test_memory_master_write_absolute_multimap_and_errors(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-chan0=0"],
            "'rp-adaptor0' property not set",
        )
        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "max-access-size=2"],
            "too small! MIN is 4",
        )
        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "max-access-size=16"],
            "too large! MAX is 8",
        )
        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "rp-chan0=1024"],
            "channel number 1024 is out of range",
        )
        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0",
             "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0"],
            "channel 0 is already in use",
        )

        done = threading.Event()

        def qtest(qt):
            # Region 0 at 0xf0000000: 8-byte write & read with relative=false
            qt.writeq(0xf0000010, 0x1122334455667788)
            self.assertEqual(qt.readq(0xf0000010), 0x8877665544332211)
            # Region 1 at 0xf0001000: 4-byte read returning RP_RESP_ADDR_ERROR
            # and RP_RESP_BUS_GENERIC_ERROR (must not hang or crash)
            qt.readl(0xf0001004)
            qt.readl(0xf0001008)
            done.set()

        def peer(conn):
            # 1. 8-byte write to absolute address 0xf0000010
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_WRITE, 0))
            ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0xf0000010, 8))
            self.assertEqual(struct.unpack("<Q", data)[0], 0x1122334455667788)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))

            # 2. 8-byte read from absolute address 0xf0000010
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0xf0000010, 8))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<Q", 0x8877665544332211), ts=ts,
            ))

            # 3. Read from second region (0xf0001004) -> RP_RESP_ADDR_ERROR
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0xf0001004, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, 0,
                attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_ADDR_ERROR << 8), ts=ts,
            ))

            # 4. Read from second region (0xf0001008) -> RP_RESP_BUS_GENERIC_ERROR
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0xf0001008, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, 0,
                attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_BUS_GENERIC_ERROR << 8),
                ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=2,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=false",
            ],
            qtest, peer,
        )

    def test_legacy_v40_peer_without_caps(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        done = threading.Event()

        def qtest(qt):
            qt.writel(0xf0000004, 0xaabbccdd)
            self.assertEqual(qt.readl(0xf0000004), 0x13572468)
            done.set()

        def peer(conn):
            # Legacy v4.0 busaccess header: 38 bytes body (no ext fields)
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_WRITE, 0))
            self.assertEqual(pkt[1], 38 + 4)
            ts, attrs, addr, alen, width, sw, mid = struct.unpack(
                ">QQQIIIH", pkt[5][:38],
            )
            self.assertFalse(attrs & RP_BUS_ATTR_EXT_BASE)
            self.assertEqual((addr, alen), (4, 4))
            self.assertEqual(struct.unpack("<I", pkt[5][38:42])[0], 0xaabbccdd)
            rsp_body = struct.pack(">QQQIIIH", ts, 0, addr, alen, width, sw, mid)
            conn.sendall(struct.pack(">5I", RP_CMD_WRITE, len(rsp_body),
                                     pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4]) +
                         rsp_body)

            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            self.assertEqual(pkt[1], 38)
            ts, attrs, addr, alen, width, sw, mid = struct.unpack(
                ">QQQIIIH", pkt[5][:38],
            )
            self.assertFalse(attrs & RP_BUS_ATTR_EXT_BASE)
            rsp_body = (struct.pack(">QQQIIIH", ts, 0, addr, alen,
                                    width, sw, mid) +
                        struct.pack("<I", 0x13572468))
            conn.sendall(struct.pack(">5I", RP_CMD_READ, len(rsp_body),
                                     pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4]) +
                         rsp_body)
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
            ],
            qtest, peer, caps_list=(),
        )

    def test_hello_version_mismatch_exits(self):
        self.require_device("remote-port")

        sock_path = self._sock_path(f"rp-ver-{time.monotonic_ns()}.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)

        def server():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                _recv_pkt(conn)
                body = struct.pack(">HHIHH", 3, 0, 20, 0, 0)
                conn.sendall(struct.pack(">5I", RP_CMD_HELLO, len(body),
                                         1, 0, 0) + body)
                time.sleep(0.5)
                conn.close()
            finally:
                srv.close()
                if os.path.exists(sock_path):
                    os.unlink(sock_path)

        t = threading.Thread(target=server)
        t.start()
        time.sleep(0.15)
        proc = subprocess.run([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], capture_output=True, text=True, timeout=5, check=False)
        t.join(timeout=4)

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("version missmatch", proc.stderr)

    def test_reentrant_mmio_with_nested_dma(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()

        def qtest(qt):
            # Trigger MMIO read; while blocked, peer performs DMA write to RAM
            self.assertEqual(qt.readl(0xf0000000), 0xfeedface)
            self.assertEqual(qt.readl(0x130000), 0x76543210)
            done.set()

        def peer(conn):
            # Receive MMIO read on dev=0, hold response while issuing DMA write
            mmio_pkt = _recv_pkt(conn)
            self.assertIsNotNone(mmio_pkt)
            self.assertEqual((mmio_pkt[0], mmio_pkt[4]), (RP_CMD_READ, 0))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(mmio_pkt[5])

            # Nested DMA write on dev=1 while QEMU is inside rp_dev_wait_slot
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 901, 0, 1,
                addr=0x130000, length=4, data=struct.pack("<I", 0x76543210),
            ))
            dma_rsp = _recv_pkt(conn)
            self.assertIsNotNone(dma_rsp)
            self.assertEqual((dma_rsp[0], dma_rsp[2]), (RP_CMD_WRITE, 901))
            self.assertTrue(dma_rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Now reply to the original MMIO read
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, mmio_pkt[2], RP_PKT_FLAGS_RESPONSE, mmio_pkt[4],
                addr, alen, data=struct.pack("<I", 0xfeedface), ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,"
                           "rp-chan0=1",
            ],
            qtest, peer,
        )

    def test_microvm_dynamic_remote_port(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-gpio")

        mmio_done = threading.Event()
        irq_done = threading.Event()

        def qtest(qt):
            self.assertEqual(qt.readl(0xf0000000), 0xcafebabe)
            mmio_done.set()
            self.assertTrue(irq_done.wait(timeout=4))

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0xcafebabe), ts=ts,
            ))
            self.assertTrue(mmio_done.wait(timeout=4))

            conn.sendall(_pack_interrupt(701, 0, 1, line=0, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 701))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            irq_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
                "-device", "remote-port-gpio,rp-adaptor0=rp0,rp-chan0=1,"
                           "irq-base=5,num-gpios=2",
            ],
            qtest, peer, machine="microvm",
        )

    def test_pci_bar64_validation_reset_and_hotunplug(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        # Realize validation for BARs, 64-bit BARs, nr-devs, and MSI-X bar
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "bar-size0=0x1001"],
            "must be a non-zero power of 2",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-io-bars=4,nr-mm-bars=3"],
            "Too many BARs",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "bar-64bit=on,nr-mm-bars=4,bar-size0=0x1000,"
                        "bar-size1=0x1000,bar-size2=0x1000,bar-size3=0x1000"],
            "exceeds available PCI BAR slots",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "bar-64bit=on,nr-mm-bars=1,"
                        "bar-size0=0x8000000000000000"],
            "is out of range for 64-bit BAR",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,nr-devs=0"],
            "nr-devs (0) must be between 1 and 22",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,nr-devs=23"],
            "nr-devs (23) must be between 1 and 22",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-devs=10,nr-mm-bars=1,bar-size0=0x1000"],
            "requires channel offset 10 >= nr-devs (10)",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "bar-64bit=on,nr-io-bars=1,nr-mm-bars=1,"
                        "bar-size0=0x100,bar-size1=0x1000,"
                        "msix-vectors=4,msix-bar=2"],
            "msix-bar (2) collides with configured BARs",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "bar-64bit=on,nr-mm-bars=3,bar-size0=0x1000,"
                        "bar-size1=0x1000,bar-size2=0x1000,"
                        "msix-vectors=4,msix-bar=-1"],
            "No free PCI BAR slot available for MSI-X",
        )

        # 64-bit MMIO BAR + I/O BAR + auto MSI-X BAR + multi-device + reset
        irq_stage = threading.Event()
        irq_done = threading.Event()
        reset_done = threading.Event()

        def qtest(qt):
            # Dev 0 at 00:04.0 (rp-chan0=0): BAR0=IO, BAR1/2=64-bit MMIO,
            # BAR3=MSI-X
            bar1_type = qt.pci_cfg_readl(0, 4, 0, 0x14)
            self.assertEqual(bar1_type & 0x7, 0x4)  # 64-bit MMIO BAR
            qt.pci_cfg_writel(0, 4, 0, 0x14, 0xe0000000)
            qt.pci_cfg_writel(0, 4, 0, 0x18, 0x00000000)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0002)  # MEMORY

            # Dev 1 at 00:05.0 (rp-chan0=32): BAR0=32-bit MMIO
            qt.pci_cfg_writel(0, 5, 0, 0x10, 0xe0100000)
            qt.pci_cfg_writew(0, 5, 0, 0x04, 0x0002)

            # Access both devices on their respective channels
            self.assertEqual(qt.readl(0xe0000000), 0x11112222)
            self.assertEqual(qt.readl(0xe0100000), 0x33334444)

            irq_stage.set()
            self.assertTrue(irq_done.wait(timeout=4))
            # Check PCI status Interrupt Status bit (bit 3 of status @ 0x06)
            # is set while line 1 is still high
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertTrue(status & 0x0008, "Expected INTx status asserted")
            reset_done.set()

        def peer(conn):
            # Dev 0 MMIO BAR (channel 0 + 10 + 1 = 11)
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_BAR_BASE + 1))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x11112222), ts=ts,
            ))

            # Dev 1 MMIO BAR (channel 32 + 10 + 0 = 42)
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, 32 + RP_PCI_DEV_BAR_BASE))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x33334444), ts=ts,
            ))

            self.assertTrue(irq_stage.wait(timeout=4))
            # Multi-line INTx aggregation: raise line 0 and line 1, lower line 0
            for pid, line, val in ((650, 0, 1), (651, 1, 1), (652, 0, 0)):
                conn.sendall(_pack_interrupt(pid, 0, RP_PCI_DEV_IRQ,
                                             line=line, val=val))
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, pid))
            irq_done.set()
            self.assertTrue(reset_done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "rp-chan0=0,bar-64bit=on,nr-io-bars=1,nr-mm-bars=1,"
                           "bar-size0=0x100,bar-size1=0x1000,"
                           "msix-vectors=4,msix-bar=-1,irq-pin=1",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x5,"
                           "rp-chan0=32,nr-mm-bars=1,bar-size0=0x1000",
            ],
            qtest, peer,
        )

    def test_pci_msix_validation_and_notify(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "msix-vectors=2049"],
            "msix-vectors (2049) must be between 0 and 2048",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-mm-bars=1,bar-size0=0x1000,"
                        "msix-vectors=4,msix-bar=0"],
            "msix-bar (0) collides with configured BARs",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "msix-vectors=4,msix-bar=6"],
            "msix-bar (6) must be between 0 and 5",
        )

        msix_enabled_ev = threading.Event()
        msix_irq_done = threading.Event()
        msix_disabled_ev = threading.Event()

        def qtest(qt):
            msix_cap = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSIX)
            self.assertIsNotNone(msix_cap, "Expected MSI-X capability")
            # Auto-allocated MSI-X BAR is BAR1 (offset 0x14)
            qt.pci_cfg_writel(0, 4, 0, 0x10, 0xe0000000)
            qt.pci_cfg_writel(0, 4, 0, 0x14, 0xe0010000)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0006)  # MEMORY | MASTER
            # Program MSI-X table entry 0 (addr=0xfee00000, data=0x50, unmasked)
            qt.writel(0xe0010000, 0xfee00000)
            qt.writel(0xe0010004, 0x00000000)
            qt.writel(0xe0010008, 0x00000050)
            qt.writel(0xe001000c, 0x00000000)
            # Enable MSI-X (bit 15 of Message Control at msix_cap + 2)
            ctrl = qt.pci_cfg_readw(0, 4, 0, msix_cap + 0x02)
            qt.pci_cfg_writew(0, 4, 0, msix_cap + 0x02,
                              (ctrl & ~0x4000) | 0x8000)
            msix_enabled_ev.set()
            self.assertTrue(msix_irq_done.wait(timeout=4))
            # Disable MSI-X -> exercises INTx fallback path
            qt.pci_cfg_writew(0, 4, 0, msix_cap + 0x02, ctrl & ~0x8000)
            msix_disabled_ev.set()

        def peer(conn):
            self.assertTrue(msix_enabled_ev.wait(timeout=4))
            # Valid MSI-X vector 0
            conn.sendall(_pack_interrupt(601, 0, RP_PCI_DEV_IRQ, line=0, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 601))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Out-of-range MSI-X vector 99 -> logged, no crash, still replies
            conn.sendall(_pack_interrupt(602, 0, RP_PCI_DEV_IRQ,
                                         line=99, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 602))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            msix_irq_done.set()
            self.assertTrue(msix_disabled_ev.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "nr-mm-bars=1,bar-size0=0x1000,"
                           "msix-vectors=4,msix-bar=-1,irq-pin=1",
            ],
            qtest, peer,
        )

    def test_sync_timestamp_preserved(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            _send_hello(conn)
            ts = 0x0102030405060708
            conn.sendall(_pack_sync(77, 0, 0, ts))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_SYNC)
            self.assertEqual(rsp[2], 77)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            # Under -S without -icount, response reports real local vmclk (0)
            self.assertEqual(struct.unpack(">Q", rsp[5])[0], 0)

        self._run_with_peer(["-S"], peer)

    def test_gpio_bounds_and_irq_reply(self):
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        self._assert_realize_error(
            ["-device", "remote-port-gpio,rp-adaptor0=rp0,rp-chan0=0,"
                        "num-gpios=1025"],
            "exceeds MAX_GPIOS",
        )
        self._assert_realize_error(
            ["-device", "remote-port-gpio,rp-adaptor0=rp0,rp-chan0=0,"
                        "irq-base=20,num-gpios=10"],
            "exceeds max GSI",
        )

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            _send_hello(conn)
            time.sleep(0.1)

            # Valid line non-posted interrupt -> expects response
            conn.sendall(_pack_interrupt(201, 0, 0, line=2, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_INTERRUPT)
            self.assertEqual(rsp[2], 201)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            _, _, rline, rval = struct.unpack(">QQIB", rsp[5])
            self.assertEqual((rline, rval), (2, 1))

            # Out-of-range line -> must not crash and must still reply
            conn.sendall(_pack_interrupt(202, 0, 0, line=99, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_INTERRUPT)
            self.assertEqual(rsp[2], 202)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Lower line 2
            conn.sendall(_pack_interrupt(203, 0, 0, line=2, val=0))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[2], 203)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Posted interrupt -> must NOT send a reply (next reply is sync)
            conn.sendall(_pack_interrupt(204, RP_PKT_FLAGS_POSTED, 0,
                                         line=1, val=1))
            conn.sendall(_pack_sync(205, 0, 0, 4321))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 205))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

        self._run_with_peer(
            ["-S", "-device",
             "remote-port-gpio,rp-adaptor0=rp0,rp-chan0=0,"
             "irq-base=10,num-gpios=4"],
            peer,
        )

    def test_memory_slave_dma_posted_zerolen_byteen(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        stage_ready = threading.Event()
        dma_done = threading.Event()

        def qtest(qt):
            # Prefill RAM at 0x100010..0x100017 with 0xaa
            qt.writel(0x100010, 0xaaaaaaaa)
            qt.writel(0x100014, 0xaaaaaaaa)
            stage_ready.set()
            self.assertTrue(dma_done.wait(timeout=4))
            # Verify posted write landed at 0x100000
            self.assertEqual(qt.readl(0x100000), 0x11223344)
            # Verify byte-enable coalesced write at 0x100010
            # Expected bytes: [0x11, 0x22, 0xaa, 0xaa, 0x55, 0x66, 0x77, 0xaa]
            self.assertEqual(qt.readl(0x100010), 0xaaaa2211)
            self.assertEqual(qt.readl(0x100014), 0xaa776655)
            # Verify streaming DMA write (len=8, sw=4) wrapped at 0x100020
            self.assertEqual(qt.readl(0x100020), 0x88776655)

        def peer(conn):
            self.assertTrue(stage_ready.wait(timeout=4))

            # 1. Posted DMA write: must NOT generate a response
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 301, RP_PKT_FLAGS_POSTED, 0,
                addr=0x100000, length=4, data=struct.pack("<I", 0x11223344),
            ))
            # Immediately follow with sync to prove posted write sent no reply
            conn.sendall(_pack_sync(302, 0, 0, 999))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_SYNC)
            self.assertEqual(rsp[2], 302)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # 2. Zero-length DMA write with stream_width=0 must not assert
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 303, 0, 0,
                addr=0x100000, length=0, stream_width=0,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_WRITE)
            self.assertEqual(rsp[2], 303)
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            # 3. Byte-enable coalesced DMA write (sw == len == 8)
            payload = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
            byte_en = bytes([0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 304, 0, 0,
                addr=0x100010, length=8, stream_width=8,
                data=payload, byte_en=byte_en,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_WRITE)
            self.assertEqual(rsp[2], 304)
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            # 4. DMA read back from 0x100010
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 305, 0, 0, addr=0x100010, length=8,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_READ)
            self.assertEqual(rsp[2], 305)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, 8)
            self.assertEqual(
                rdata,
                bytes([0x11, 0x22, 0xaa, 0xaa, 0x55, 0x66, 0x77, 0xaa]),
            )

            # 4b. Streaming DMA write (len=8, stream_width=4) & streaming read
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 308, 0, 0, addr=0x100020, length=8,
                stream_width=4,
                data=bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 308))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 309, 0, 0, addr=0x100020, length=8,
                stream_width=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_READ, 309))
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(
                rdata,
                bytes([0x55, 0x66, 0x77, 0x88, 0x55, 0x66, 0x77, 0x88]),
            )

            # 4c. DMA read with byte_en
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 310, 0, 0, addr=0x100020, length=4,
                stream_width=4, byte_en=bytes([0xff, 0x00, 0xff, 0x00]),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_READ, 310))
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual((rdata[0], rdata[2]), (0x55, 0x77))

            # 5. Malformed DMA (len>0 with stream_width=0, and non-zero width)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 306, 0, 0, addr=0x100000, length=4,
                stream_width=0, data=b"\x01\x02\x03\x04",
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 306))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 307, 0, 0, addr=0x100000, length=4,
                width=3, data=b"\x01\x02\x03\x04",
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 307))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)
            dma_done.set()
            time.sleep(0.1)

        self._run_with_qtest_and_peer(
            ["-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0"],
            qtest, peer,
        )

    def test_pci_bars_io_mmio_and_dma(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        bars_ready = threading.Event()
        dma_done = threading.Event()
        seen = {}

        def qtest(qt):
            # Device at 00:04.0: BAR0 = I/O (0x100), BAR1 = MMIO (0x1000)
            qt.pci_cfg_writel(0, 4, 0, 0x10, 0x0000c001)
            qt.pci_cfg_writel(0, 4, 0, 0x14, 0xe0000000)
            # Enable IO | MEMORY | BUS MASTER
            qt.pci_cfg_writel(0, 4, 0, 0x04, 0x00000007)

            # Prefill RAM for byte-enable DMA check
            qt.writel(0x120010, 0xbbbbbbbb)
            qt.writel(0x120014, 0xbbbbbbbb)

            # I/O BAR write & read (channel 10, RP_BUS_ATTR_IO_ACCESS)
            qt.outl(0xc004, 0x12345678)
            self.assertEqual(qt.inl(0xc004), 0x87654321)

            # MMIO BAR write & 1-byte / 4-byte read (channel 11, no IO attr)
            qt.writel(0xe0000008, 0xabcdef01)
            self.assertEqual(qt.readl(0xe0000008), 0x10fedcba)
            self.assertEqual(qt.readb(0xe000000c), 0x5a)

            bars_ready.set()
            self.assertTrue(dma_done.wait(timeout=4))

            # Verify posted DMA write and byte-enable DMA write in RAM
            self.assertEqual(qt.readl(0x120000), 0x55667788)
            self.assertEqual(qt.readl(0x120010), 0xbb2211bb)
            self.assertEqual(qt.readl(0x120014), 0xbbbb6655)
            self.assertEqual(qt.readl(0x120020), 0xdeadbeef)

        def peer(conn):
            # 1. Expect I/O BAR write on dev=10 with RP_BUS_ATTR_IO_ACCESS
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_WRITE, RP_PCI_DEV_BAR_BASE + 0))
            ts, attrs, addr, alen, _, _, data, _ = _unpack_busaccess_ext(pkt[5])
            self.assertTrue(attrs & RP_BUS_ATTR_IO_ACCESS)
            self.assertEqual((addr, alen), (0x4, 4))
            self.assertEqual(struct.unpack("<I", data)[0], 0x12345678)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))

            # 2. Expect I/O BAR read on dev=10 with RP_BUS_ATTR_IO_ACCESS
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_BAR_BASE + 0))
            ts, attrs, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertTrue(attrs & RP_BUS_ATTR_IO_ACCESS)
            self.assertEqual((addr, alen), (0x4, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x87654321), ts=ts,
            ))

            # 3. Expect MMIO BAR write on dev=11 without RP_BUS_ATTR_IO_ACCESS
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_WRITE, RP_PCI_DEV_BAR_BASE + 1))
            ts, attrs, addr, alen, _, _, data, _ = _unpack_busaccess_ext(pkt[5])
            self.assertFalse(attrs & RP_BUS_ATTR_IO_ACCESS)
            self.assertEqual((addr, alen), (0x8, 4))
            self.assertEqual(struct.unpack("<I", data)[0], 0xabcdef01)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))

            # 4. Expect MMIO BAR 4-byte read on dev=11
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_BAR_BASE + 1))
            ts, attrs, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertFalse(attrs & RP_BUS_ATTR_IO_ACCESS)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x10fedcba), ts=ts,
            ))

            # 5. Expect MMIO BAR 1-byte read on dev=11
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_BAR_BASE + 1))
            ts, attrs, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0xc, 1))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=bytes([0x5a]), ts=ts,
            ))

            self.assertTrue(bars_ready.wait(timeout=4))

            # 6. PCI posted DMA write (no reply) followed by sync
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 401, RP_PKT_FLAGS_POSTED, RP_PCI_DEV_DMA,
                addr=0x120000, length=4, data=struct.pack("<I", 0x55667788),
            ))
            conn.sendall(_pack_sync(402, 0, 0, 1234))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 402))

            # 7. PCI zero-length DMA write (stream_width=0)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 403, 0, RP_PCI_DEV_DMA,
                addr=0x120000, length=0, stream_width=0,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 403))

            # 8. PCI byte-enable coalesced DMA write
            payload = bytes([0x00, 0x11, 0x22, 0x33, 0x55, 0x66, 0x77, 0x88])
            byte_en = bytes([0x00, 0xff, 0xff, 0x00, 0xff, 0xff, 0x00, 0x00])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 404, 0, RP_PCI_DEV_DMA,
                addr=0x120010, length=8, stream_width=8,
                data=payload, byte_en=byte_en,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 404))

            # 8b. PCI DMA read back from 0x120010
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 409, 0, RP_PCI_DEV_DMA,
                addr=0x120010, length=8,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_READ, 409))
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, 8)
            self.assertEqual(
                rdata,
                bytes([0xbb, 0x11, 0x22, 0xbb, 0x55, 0x66, 0xbb, 0xbb]),
            )

            # 8c. Streaming PCI DMA write (len=8, stream_width=4)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 410, 0, RP_PCI_DEV_DMA,
                addr=0x120020, length=8, stream_width=4,
                data=struct.pack("<II", 0x11223344, 0xdeadbeef),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 410))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            # 8d. DMA on wrong PCI channel -> RP_RESP_ADDR_ERROR
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 411, 0, RP_PCI_DEV_IRQ,
                addr=0x120000, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_READ, 411))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)

            # 9. Malformed PCI DMA (len>0, sw=0 and non-zero width)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 407, 0, RP_PCI_DEV_DMA, addr=0x120000,
                length=4, stream_width=0, data=b"\x01\x02\x03\x04",
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 407))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 408, 0, RP_PCI_DEV_DMA, addr=0x120000,
                length=4, width=3, data=b"\x01\x02\x03\x04",
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 408))
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)

            # 10. Non-posted PCI INTx IRQ assert & deassert -> stack reply
            conn.sendall(_pack_interrupt(405, 0, RP_PCI_DEV_IRQ, line=0, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 405))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            conn.sendall(_pack_interrupt(406, 0, RP_PCI_DEV_IRQ, line=0, val=0))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 406))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            seen["ok"] = True
            dma_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "nr-io-bars=1,nr-mm-bars=1,"
                           "bar-size0=0x100,bar-size1=0x1000",
            ],
            qtest, peer,
        )
        self.assertTrue(seen.get("ok"))

    def test_pci_msi_validation_and_notify(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,msi-vectors=3"],
            "msi-vectors (3) must be 0 or a power of 2",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,msi-vectors=64"],
            "msi-vectors (64) must be 0 or a power of 2",
        )

        msi_enabled_ev = threading.Event()
        msi_irq_done = threading.Event()
        msi_disabled_ev = threading.Event()

        def qtest(qt):
            msi_cap = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            self.assertIsNotNone(msi_cap, "Expected MSI capability")
            # Program 64-bit MSI address/data and enable MSI (bit 0) + 4 vecs
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)  # Bus Master
            qt.pci_cfg_writel(0, 4, 0, msi_cap + 0x04, 0xfee00000)
            qt.pci_cfg_writel(0, 4, 0, msi_cap + 0x08, 0x00000000)
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x0c, 0x0040)
            ctrl = qt.pci_cfg_readw(0, 4, 0, msi_cap + 0x02)
            # Enable MSI (bit 0) and allocate 4 vectors (bits 6:4 = 2)
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02,
                              (ctrl & ~0x0070) | 0x0021)
            msi_enabled_ev.set()
            self.assertTrue(msi_irq_done.wait(timeout=4))
            # Disable MSI -> exercises INTx fallback path
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl & ~0x0001)
            msi_disabled_ev.set()

        def peer(conn):
            self.assertTrue(msi_enabled_ev.wait(timeout=4))
            # Valid MSI vector 1
            conn.sendall(_pack_interrupt(501, 0, RP_PCI_DEV_IRQ, line=1, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 501))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Out-of-range MSI vector 10 -> logged, no crash, still replies
            conn.sendall(_pack_interrupt(502, 0, RP_PCI_DEV_IRQ,
                                         line=10, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 502))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            msi_irq_done.set()
            self.assertTrue(msi_disabled_ev.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=4,irq-pin=1",
            ],
            qtest, peer,
        )

    def test_pci_snoop_and_remote_config(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        # 1. snoop-config=true: writes forwarded on RP_PCI_DEV_CONFIG, reads local
        done = threading.Event()

        def qtest_snoop(qt):
            # Local read should return configured vendor/device ID without peer
            self.assertEqual(qt.pci_cfg_readl(0, 4, 0, 0x00), 0x43211af4)
            # Write PCI_INTERRUPT_LINE (0x3c) -> snooped to peer
            qt.pci_cfg_writel(0, 4, 0, 0x3c, 0x0000010b)
            self.assertEqual(qt.pci_cfg_readb(0, 4, 0, 0x3c), 0x0b)
            done.set()

        def peer_snoop(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_WRITE, RP_PCI_DEV_CONFIG))
            ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0x3c, 4))
            self.assertEqual(struct.unpack("<I", data)[0], 0x0000010b)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "vendor-id=0x1af4,device-id=0x4321,snoop-config=on",
            ],
            qtest_snoop, peer_snoop,
        )

        # 2. remote-config=true: reads forwarded to peer on RP_PCI_DEV_CONFIG
        done.clear()

        def qtest_remote(qt):
            val = qt.pci_cfg_readl(0, 4, 0, 0x00)
            self.assertEqual(val, 0xbeefcafe)
            # Peer error response on non-emulated offset must return all-ones
            err_val = qt.pci_cfg_readl(0, 4, 0, 0x2c)
            self.assertEqual(err_val, 0xffffffff)
            done.set()

        def peer_remote(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_CONFIG))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0x0, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0xbeefcafe), ts=ts,
            ))

            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_READ, RP_PCI_DEV_CONFIG))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual((addr, alen), (0x2c, 4))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, 0, attrs=RP_BUS_ATTR_EXT_BASE |
                (RP_RESP_ADDR_ERROR << 8), ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_remote, peer_remote,
        )

    def test_pci_hybrid_pcie_vs_conventional(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        # 1. Native PCIe endpoint on q35 behind pcie-root-port
        qtest_done = threading.Event()

        def qtest_pcie(qt):
            # Program pcie-root-port (00:02.0) secondary/subordinate bus = 1
            qt.pci_cfg_writel(0, 2, 0, 0x18, 0x00010100)
            # Enable Q35 PCIEXBAR (ECAM) at 0xb0000000 (256MB)
            qt.pci_cfg_writel(0, 0, 0, 0x60, 0xb0000001)

            # Endpoint is at 01:00.0
            vid_did = qt.pci_cfg_readl(1, 0, 0, 0x00)
            self.assertEqual(vid_did & 0xffff, 0x1af4)
            exp_cap = qt.pci_find_cap(1, 0, 0, PCI_CAP_ID_EXP)
            self.assertIsNotNone(exp_cap, "Expected PCIe Express capability")
            # Extended config space at 0x100 must be valid (0x0, not 0xffffffff)
            ecam_100 = qt.readl(0xb0000000 + (1 << 20) + 0x100)
            self.assertNotEqual(ecam_100, 0xffffffff)
            qtest_done.set()

        def peer_wait(conn):
            self.assertTrue(qtest_done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "pcie-root-port,id=rp_root,bus=pcie.0,addr=0x2,"
                           "chassis=1,slot=1",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                           "bus=rp_root,addr=0x0,vendor-id=0x1af4,"
                           "device-id=0x1234",
            ],
            qtest_pcie, peer_wait, machine="q35",
        )

        # 2. Conventional PCI mode on pc (i440fx): no PCIe Express cap
        qtest_done.clear()

        def qtest_pci(qt):
            vid_did = qt.pci_cfg_readl(0, 4, 0, 0x00)
            self.assertEqual(vid_did, 0x12341af4)
            exp_cap = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_EXP)
            self.assertIsNone(exp_cap,
                              "Conventional PCI must not expose PCIe cap")
            qtest_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                           "addr=0x4,vendor-id=0x1af4,device-id=0x1234",
            ],
            qtest_pci, peer_wait, machine="pc",
        )

    def test_hello_caps_framing(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            self.assertEqual(pkt[1], 24)
            self.assertEqual(struct.unpack(">3I", pkt[5][12:24]),
                             (CAP_BUSACCESS_EXT_BASE,
                              CAP_BUSACCESS_EXT_BYTE_EN,
                              CAP_WIRE_POSTED_UPDATES))
            _send_hello(conn)
            time.sleep(0.2)

        self._run_with_peer(["-S"], peer)

    def test_sync_timer_hit(self):
        self.require_device("remote-port")
        sock_path = self._sock_path("rp-sync.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        errors = []

        def server():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_HELLO)
                _send_hello(conn)
                deadline = time.time() + 3
                while time.time() < deadline:
                    rsp = _recv_pkt(conn)
                    self.assertIsNotNone(rsp)
                    if rsp[0] == RP_CMD_SYNC and not (rsp[3] & RP_PKT_FLAGS_RESPONSE):
                        conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(rsp[5]),
                                                 rsp[2], RP_PKT_FLAGS_RESPONSE,
                                                 rsp[4]) + rsp[5])
                        conn.close()
                        return
                raise AssertionError("No RP_CMD_sync received from sync_timer_hit")
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(sock_path):
                    os.unlink(sock_path)

        thread = threading.Thread(target=server)
        thread.start()
        time.sleep(0.15)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=on,sync-quantum=100000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        thread.join(timeout=6)
        alive = proc.poll() is None
        if alive:
            proc.terminate()
            proc.wait(timeout=3)
        self.assertEqual(errors, [])
        self.assertTrue(alive)

    def test_rx_queue_flood_no_deadlock(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            _send_hello(conn)
            time.sleep(0.1)
            body = struct.pack(">QQIB", 0, 0, 0, 1)
            batch = b"".join(
                struct.pack(">5I", RP_CMD_INTERRUPT, len(body), 100 + i,
                            RP_PKT_FLAGS_POSTED, 500) + body
                for i in range(4000)
            )
            conn.sendall(batch)
            sbody = struct.pack(">Q", 12345)
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody), 9999, 0, 0) +
                         sbody)
            while True:
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                if rsp[0] == RP_CMD_SYNC and rsp[2] == 9999 and \
                        (rsp[3] & RP_PKT_FLAGS_RESPONSE):
                    break
            conn.sendall(struct.pack(">5I", RP_CMD_INTERRUPT, len(body),
                                     10000, 0, 500) + body)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_INTERRUPT)
            self.assertEqual(rsp[2], 10000)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

        self._run_with_peer(["-S"], peer)

    def test_invalid_packets_do_not_abort(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            _send_hello(conn)
            time.sleep(0.1)
            conn.sendall(struct.pack(">5I", RP_CMD_NOP, 0, 10, 0, 0))
            body = struct.pack(">QQIB", 0, 0, 0, 1)
            conn.sendall(struct.pack(">5I", RP_CMD_INTERRUPT, len(body),
                                     11, RP_PKT_FLAGS_POSTED, 500) + body)
            conn.sendall(struct.pack(">5I", RP_CMD_INTERRUPT, len(body),
                                     12, 0, 500) + body)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_INTERRUPT)
            self.assertEqual(rsp[2], 12)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            rbody = struct.pack(">QQQIIIHHIIIII", 0, RP_BUS_ATTR_EXT_BASE,
                                0x1000, 4, 0, 4, 0, 0, 0, 80, 0, 84, 0)
            conn.sendall(struct.pack(">5I", RP_CMD_READ, len(rbody),
                                     13, 0, 2000) + rbody)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_READ)
            self.assertEqual(rsp[2], 13)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            attrs = struct.unpack(">Q", rsp[5][8:16])[0]
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)

        self._run_with_peer(["-S"], peer)

    def test_irq_pin_zero_and_hello(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            self.assertEqual(pkt[1], 24)
            self.assertEqual(struct.unpack(">3I", pkt[5][12:24]),
                             (CAP_BUSACCESS_EXT_BASE,
                              CAP_BUSACCESS_EXT_BYTE_EN,
                              CAP_WIRE_POSTED_UPDATES))
            _send_hello(conn)
            time.sleep(0.1)
            # Send non-posted INTx assert/deassert with irq-pin=0 -> must not
            # crash and must still reply
            for pid, val in ((750, 1), (751, 0)):
                conn.sendall(_pack_interrupt(pid, 0, RP_PCI_DEV_IRQ,
                                             line=0, val=val))
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, pid))
                self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

        self._run_with_peer(
            ["-S", "-device",
             "remote-port-pci-device,rp-adaptor0=rp0,irq-pin=0,msi-vectors=1"],
            peer,
        )

    def test_irq_pin_out_of_range_rejected(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        sock_path = self._sock_path("rp-pin5.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        try:
            proc = subprocess.run([
                self.qemu_bin, "-M", "q35", "-accel", "tcg",
                "-display", "none", "-nodefaults", "-S",
                "-chardev", f"socket,id=rpc,path={sock_path}",
                "-device", "remote-port,id=rp0,chrdev-id=rpc",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,irq-pin=5",
            ], capture_output=True, text=True, timeout=5, check=False)
        finally:
            srv.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("irq-pin (5) must be between 0 and 4", proc.stderr)

    def test_duplicate_hello_ignored(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            _send_hello(conn, pkt_id=1)
            _send_hello(conn, pkt_id=2)
            sbody = struct.pack(">Q", 42)
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody), 100, 0, 0) +
                         sbody)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_SYNC)
            self.assertEqual(rsp[2], 100)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

        self._run_with_peer(["-S"], peer)

    def test_delayed_hello_blocks_mmio_access(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path("rp-b5.sock")
        qmp_sock = self._sock_path("rp-b5-qmp.sock")
        for path in (rp_sock, qmp_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        errors = []
        qmp_out = []
        times = {}
        t0 = time.monotonic()

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_HELLO)
                time.sleep(0.5)
                times["tx_hello"] = time.monotonic() - t0
                _send_hello(conn)
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_READ)
                self.assertEqual(pkt[1], 60)
                times["rx_read"] = time.monotonic() - t0
                ts, attrs, addr, alen, width, sw = struct.unpack(">QQQIII",
                                                                 pkt[5][:36])
                self.assertTrue(attrs & RP_BUS_ATTR_EXT_BASE)
                self.assertEqual(alen, 4)
                rsp_body = struct.pack(">QQQIIIHHIIIII", ts,
                                       RP_BUS_ATTR_EXT_BASE, addr, 4,
                                       width, sw, 0, 0, 0, 80, 0, 84, 0)
                conn.sendall(struct.pack(">5I", RP_CMD_READ, 64, pkt[2],
                                         RP_PKT_FLAGS_RESPONSE, pkt[4]) +
                             rsp_body + struct.pack("<I", 0xdeadbeef))
                time.sleep(0.1)
                conn.close()
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        t_peer = threading.Thread(target=peer)
        t_peer.start()
        time.sleep(0.15)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_sock},server,nowait",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-master,id=rpmm0,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def qmp_client():
            try:
                for _ in range(50):
                    if os.path.exists(qmp_sock):
                        break
                    time.sleep(0.05)
                q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                q.settimeout(5)
                q.connect(qmp_sock)
                f = q.makefile("rwb", buffering=0)
                f.readline()
                f.write(b'{"execute":"qmp_capabilities"}\n')
                f.readline()
                times["tx_xp"] = time.monotonic() - t0
                f.write(b'{"execute":"human-monitor-command",'
                        b'"arguments":{"command-line":"xp /1wx 0xf0000000"}}\n')
                qmp_out.append(json.loads(f.readline().decode()))
                q.close()
            except Exception as exc:
                errors.append(exc)

        t_qmp = threading.Thread(target=qmp_client)
        t_qmp.start()
        t_peer.join(timeout=6)
        t_qmp.join(timeout=6)
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        if os.path.exists(qmp_sock):
            os.unlink(qmp_sock)

        self.assertEqual(errors, [])
        self.assertIn("0xdeadbeef", qmp_out[0].get("return", ""))
        self.assertLess(times["tx_xp"], times["tx_hello"])
        self.assertLessEqual(times["tx_hello"], times["rx_read"])

    def test_malformed_hello_caps_ignored(self):
        self.require_device("remote-port")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            # Send hello with out-of-bounds caps offset/len
            body = struct.pack(">HHIHH", 4, 3, 9999, 100, 0)
            conn.sendall(struct.pack(">5I", RP_CMD_HELLO, len(body), 1, 0, 0) +
                         body)
            conn.sendall(_pack_sync(801, 0, 0, 555))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 801))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

        self._run_with_peer(["-S"], peer)

    def test_malformed_and_truncated_packets_rejected(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)
            # caps.reserved0 must be zero-initialized (no stack leak)
            _, _, _, _, reserved0 = struct.unpack(">HHIHH", pkt[5][:12])
            self.assertEqual(reserved0, 0)
            _send_hello(conn)
            time.sleep(0.1)

            # Empty payloads for commands requiring a payload
            for idx, cmd in enumerate((RP_CMD_HELLO, RP_CMD_READ, RP_CMD_WRITE,
                                       RP_CMD_INTERRUPT, RP_CMD_SYNC), 1):
                conn.sendall(struct.pack(">5I", cmd, 0, 1000 + idx, 0, 0))

            # Truncated payloads
            conn.sendall(struct.pack(">5I", RP_CMD_HELLO, 2, 1010, 0, 0) +
                         b"\x00\x04")
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, 4, 1011, 0, 0) +
                         b"\x00" * 4)
            conn.sendall(struct.pack(">5I", RP_CMD_INTERRUPT, 8, 1012, 0, 0) +
                         b"\x00" * 8)
            conn.sendall(struct.pack(">5I", RP_CMD_READ, 10, 1013, 0, 0) +
                         b"\x00" * 10)

            # Out-of-bounds data_offset on DMA write
            bad_data_off = struct.pack(
                ">QQQIIIHHIIIII",
                0, RP_BUS_ATTR_EXT_BASE, 0x100000, 4, 0, 4,
                0, 0, 0, 9999, 0, 84, 0,
            ) + b"\xaa\xbb\xcc\xdd"
            conn.sendall(struct.pack(">5I", RP_CMD_WRITE, len(bad_data_off),
                                     1014, 0, 0) + bad_data_off)

            # Truncated data payload (busaccess.len=64, only 4 bytes attached)
            short_data = struct.pack(
                ">QQQIIIHHIIIII",
                0, RP_BUS_ATTR_EXT_BASE, 0x100000, 64, 0, 64,
                0, 0, 0, 80, 0, 84, 0,
            ) + b"\xaa\xbb\xcc\xdd"
            conn.sendall(struct.pack(">5I", RP_CMD_WRITE, len(short_data),
                                     1015, 0, 0) + short_data)

            # uint32-overflowing byte_enable_offset + byte_enable_len
            overflow_be = struct.pack(
                ">QQQIIIHHIIIII",
                0, RP_BUS_ATTR_EXT_BASE, 0x100000, 4, 0, 4,
                0, 0, 0, 80, 0, 0xfffffff0, 0x20,
            ) + b"\xaa\xbb\xcc\xdd"
            conn.sendall(struct.pack(">5I", RP_CMD_WRITE, len(overflow_be),
                                     1016, 0, 0) + overflow_be)

            # Stream must remain healthy and respond to a valid sync
            conn.sendall(_pack_sync(1099, 0, 0, 0x12345))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 1099))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            # Under -S without -icount, response reports real local vmclk (0)
            self.assertEqual(struct.unpack(">Q", rsp[5])[0], 0)

        self._run_with_peer(
            ["-S", "-device",
             "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0"],
            peer,
        )

    def test_duplicate_response_and_short_read_response(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "rp-chan0=0,map-num=1,map-size=0"],
            "map-size must be non-zero when map-num > 0",
        )

        done = threading.Event()

        def qtest(qt):
            self.assertEqual(qt.readl(0xf0000000), 0x12345678)
            # Second read gets a short (2-byte) RP_RESP_OK -> must not crash
            qt.readl(0xf0000004)
            # Third read succeeds cleanly
            self.assertEqual(qt.readl(0xf0000008), 0x87654321)
            done.set()

        def peer(conn):
            # 1. Send valid response + immediate duplicate + stray response
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            rsp1 = _pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x12345678), ts=ts,
            )
            conn.sendall(rsp1 + rsp1)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 999999, RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0xdeadbeef), ts=ts,
            ))

            # 2. Short RP_RESP_OK read response (2 bytes for 4-byte read)
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            ts, _, addr, _, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, 2, data=b"\xaa\xbb", ts=ts,
            ))

            # 3. Normal read response
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x87654321), ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
            ],
            qtest, peer,
        )

    def test_dma_read_byteen_zeroes_masked_bytes(self):
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            qt.writel(0x140000, 0x44332211)
            ready.set()
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            self.assertTrue(ready.wait(timeout=4))
            # 1. Full DMA read populates s->rsp with 0x11, 0x22, 0x33, 0x44
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1101, 0, 0, addr=0x140000, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, _, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual(rdata, bytes([0x11, 0x22, 0x33, 0x44]))

            # 2. Byte-enable DMA read: masked bytes must be 0x00, not stale
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1102, 0, 0, addr=0x140000, length=4,
                stream_width=4, byte_en=bytes([0xff, 0x00, 0xff, 0x00]),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, bytes([0x11, 0x00, 0x33, 0x00]))

            # 3. Failed DMA read (invalid non-pow2 width=3): response data must be zeroed
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1103, 0, 0, addr=0x140000, length=4, width=3,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)
            self.assertEqual(rdata, b"\x00\x00\x00\x00")
            done.set()

        self._run_with_qtest_and_peer(
            ["-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0"],
            qtest, peer,
        )

    def test_pci_dma_read_zeroing_and_bar_size_bounds(self):
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-io-bars=1,nr-mm-bars=0,bar-size0=2"],
            "must be between 0x4 and 0x10000",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-io-bars=1,nr-mm-bars=0,bar-size0=0x20000"],
            "must be between 0x4 and 0x10000",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-mm-bars=1,bar-size0=8"],
            "out of range for 32-bit BAR",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-mm-bars=1,bar-size0=0x100000000"],
            "out of range for 32-bit BAR",
        )

        ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)  # Bus Master
            qt.writel(0x150000, 0x88776655)
            ready.set()
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            self.assertTrue(ready.wait(timeout=4))
            # 1. Full PCI DMA read populates s->rsp
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1201, 0, RP_PCI_DEV_DMA, addr=0x150000, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, _, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual(rdata, bytes([0x55, 0x66, 0x77, 0x88]))

            # 2. Byte-enable PCI DMA read: masked bytes must be 0x00
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1202, 0, RP_PCI_DEV_DMA, addr=0x150000, length=4,
                stream_width=4, byte_en=bytes([0x00, 0xff, 0x00, 0xff]),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, bytes([0x00, 0x66, 0x00, 0x88]))

            # 3. Failed PCI DMA read (invalid non-pow2 width=3): data must be zeroed
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1203, 0, RP_PCI_DEV_DMA, addr=0x150000, length=4,
                width=3,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)
            self.assertEqual(rdata, b"\x00\x00\x00\x00")
            done.set()

        self._run_with_qtest_and_peer(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4"],
            qtest, peer,
        )


    def test_read_error_response_includes_zero_payload(self):
        """Read error responses must carry zero-filled data matching len."""
        self.require_device("remote-port")
        done = threading.Event()

        def qtest(qt):
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            # Send a 4-byte read to an unmapped channel (dev=2000).
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1301, 0, 2000, addr=0x1000, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_READ)
            self.assertEqual(rsp[2], 1301)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            _, attrs, _, rlen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)
            self.assertEqual(rlen, 4)
            self.assertEqual(rdata, b"\x00\x00\x00\x00")
            done.set()

        self._run_with_qtest_and_peer([], qtest, peer)

    def test_unrealize_unblocks_protocol_thread(self):
        """Unrealizing remote-port must wake a blocked reader without hanging."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-unrealize-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-unrealize-{time.monotonic_ns()}.sock")
        for p in (sock_path, qmp_path):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = None
        qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)
            time.sleep(0.15)

            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            # Keep peer socket open while unrealizing rp0.
            qmp.sendall(
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n'
            )
            resp = qmp.recv(4096).decode()
            self.assertIn('"return": {}', resp)

            qmp.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            if qmp is not None:
                qmp.close()
            if conn is not None:
                conn.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            srv.close()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)

    def test_malformed_response_does_not_hang_master(self):
        """Malformed response packets must wake the waiting master slot."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        done = threading.Event()

        def qtest(qt):
            # First read gets a malformed empty response -> must return without
            # hanging (MEMTX_ERROR -> all-ones).
            val1 = qt.readl(0xf0000000)
            self.assertEqual(val1, 0xffffffff)
            # Subsequent normal read must still succeed.
            val2 = qt.readl(0xf0000004)
            self.assertEqual(val2, 0x12345678)
            done.set()

        def peer(conn):
            # 1. Receive first read and send malformed empty-payload response.
            req1 = _recv_pkt(conn)
            self.assertIsNotNone(req1)
            self.assertEqual(req1[0], RP_CMD_READ)
            conn.sendall(struct.pack(">5I", req1[0], 0, req1[2],
                                     RP_PKT_FLAGS_RESPONSE, req1[4]))

            # 2. Receive second read and send valid response.
            req2 = _recv_pkt(conn)
            self.assertIsNotNone(req2)
            self.assertEqual(req2[0], RP_CMD_READ)
            ts, _, addr, length, _, _, _, _ = _unpack_busaccess_ext(req2[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, req2[2], RP_PKT_FLAGS_RESPONSE, req2[4],
                addr=addr, length=length, data=struct.pack("<I", 0x12345678),
                ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000",
            ],
            qtest, peer,
        )

    def test_legacy_caps_ext_base_dma_read(self):
        """EXT_BASE DMA reads from a legacy-caps peer must not corrupt data."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")
        self.require_device("remote-port-pci-device")

        ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)  # Bus Master
            qt.writel(0x160000, 0xdeadbeef)
            qt.writel(0x160004, 0xcafebabe)
            ready.set()
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            self.assertTrue(ready.wait(timeout=4))
            # 1. Memory-slave DMA read with RP_BUS_ATTR_EXT_BASE
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1401, 0, 0, addr=0x160000, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, rlen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rlen, 4)
            self.assertEqual(rdata, struct.pack("<I", 0xdeadbeef))

            # 2. PCI DMA read with RP_BUS_ATTR_EXT_BASE
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1402, 0, 10 + RP_PCI_DEV_DMA,
                addr=0x160004, length=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, rlen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rlen, 4)
            self.assertEqual(rdata, struct.pack("<I", 0xcafebabe))
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                           "rp-chan0=10,addr=0x4",
            ],
            qtest, peer, caps_list=(),
        )

    def test_pci_msi_disable_restores_held_intx(self):
        """Disabling MSI must restore a still-held INTx level, and stay clear if lowered."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        intx_asserted = threading.Event()
        msi_reenabled = threading.Event()
        intx_lowered = threading.Event()
        done = threading.Event()

        def qtest(qt):
            msi_cap = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            self.assertIsNotNone(msi_cap)
            ctrl = qt.pci_cfg_readw(0, 4, 0, msi_cap + 0x02)

            self.assertTrue(intx_asserted.wait(timeout=4))
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertEqual(status & 0x0008, 0x0008,
                             f"Expected INTx asserted before MSI enable: 0x{status:04x}")

            # Enable MSI -> PCI core deasserts INTx
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl | 0x0001)
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertEqual(status & 0x0008, 0,
                             f"Expected INTx deasserted when MSI enabled: 0x{status:04x}")

            # Disable MSI while line 0 is still held high -> INTx must be restored
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl & ~0x0001)
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertEqual(status & 0x0008, 0x0008,
                             f"Held INTx not restored after MSI disable: 0x{status:04x}")

            # Re-enable MSI, let peer lower line 0, then disable MSI -> INTx must stay clear
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl | 0x0001)
            msi_reenabled.set()
            self.assertTrue(intx_lowered.wait(timeout=4))
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl & ~0x0001)
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertEqual(status & 0x0008, 0,
                             f"Stale INTx asserted after line lowered under MSI: 0x{status:04x}")
            done.set()

        def peer(conn):
            conn.sendall(_pack_interrupt(1610, 0, RP_PCI_DEV_IRQ, line=0, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 1610))
            intx_asserted.set()

            self.assertTrue(msi_reenabled.wait(timeout=4))
            conn.sendall(_pack_interrupt(1611, 0, RP_PCI_DEV_IRQ, line=0, val=0))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 1611))
            intx_lowered.set()

            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=4,irq-pin=1",
            ],
            qtest, peer,
        )

    def test_pci_msi_disable_no_spurious_intx(self):
        """MSI interrupts must not pollute irq_levels and trigger INTx on disable."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        msi_enabled_ev = threading.Event()
        msi_irq_done = threading.Event()
        msi_disabled_ev = threading.Event()

        def qtest(qt):
            msi_cap = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            self.assertIsNotNone(msi_cap)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)  # Bus Master
            qt.pci_cfg_writel(0, 4, 0, msi_cap + 0x04, 0xfee00000)
            qt.pci_cfg_writel(0, 4, 0, msi_cap + 0x08, 0x00000000)
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x0c, 0x0040)
            ctrl = qt.pci_cfg_readw(0, 4, 0, msi_cap + 0x02)
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02,
                              (ctrl & ~0x0070) | 0x0021)
            msi_enabled_ev.set()
            self.assertTrue(msi_irq_done.wait(timeout=4))
            # Disable MSI and verify PCI_STATUS_INTERRUPT (bit 3) stays clear.
            qt.pci_cfg_writew(0, 4, 0, msi_cap + 0x02, ctrl & ~0x0001)
            status = qt.pci_cfg_readw(0, 4, 0, 0x06)
            self.assertEqual(status & 0x0008, 0,
                             f"Spurious INTx asserted after MSI disable: 0x{status:04x}")
            msi_disabled_ev.set()

        def peer(conn):
            self.assertTrue(msi_enabled_ev.wait(timeout=4))
            # Edge-triggered MSI pulse (val=1 only, no val=0).
            conn.sendall(_pack_interrupt(1601, 0, RP_PCI_DEV_IRQ, line=1, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 1601))
            msi_irq_done.set()
            self.assertTrue(msi_disabled_ev.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=4,irq-pin=1",
            ],
            qtest, peer,
        )

    def test_sync_ignores_unsolicited_and_mismatched_id_responses(self):
        """Sync must ignore unsolicited or wrong-id sync responses."""
        self.require_device("remote-port")

        bogus_sent = threading.Event()
        step_done = threading.Event()

        def qtest(qt):
            self.assertTrue(bogus_sent.wait(timeout=4))
            time.sleep(0.1)
            qt.cmd("clock_step 1000000")
            step_done.set()

        def peer(conn):
            # 1. Send unsolicited sync response before any sync is in flight.
            sbody = struct.pack(">Q", 0)
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody), 99999,
                                     RP_PKT_FLAGS_RESPONSE, 0) + sbody)
            bogus_sent.set()

            # 2. Receive real sync request from sync_timer_hit().
            req = _recv_pkt(conn)
            self.assertIsNotNone(req)
            self.assertEqual(req[0], RP_CMD_SYNC)
            req_id = req[2]
            ts = struct.unpack(">Q", req[5][:8])[0]

            # 3. Send wrong-id sync response; qtest clock_step must still wait.
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, 8, req_id + 1,
                                     RP_PKT_FLAGS_RESPONSE, 0) +
                         struct.pack(">Q", ts))
            self.assertFalse(step_done.wait(timeout=0.25),
                             "sync completed on unsolicited or mismatched id")

            # 4. Send matching-id sync response; clock_step must now finish.
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, 8, req_id,
                                     RP_PKT_FLAGS_RESPONSE, 0) +
                         struct.pack(">Q", ts))
            self.assertTrue(step_done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            ["-global", "remote-port.sync=on", "-global", "remote-port.sync-quantum=1000000"],
            qtest, peer,
        )

    def test_gpio_level_normalization_and_cache(self):
        """GPIO handler must normalize non-zero levels to 1 without int8 truncation."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        done = threading.Event()

        def qtest(qt):
            # 256 would truncate to 0 in uint8_t/int8_t; must normalize to 1.
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 256")
            # 255 would truncate to -1 (CACHE_INVALID); must hit cache (1 == 1).
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 255")
            # Deassert must produce val=0.
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 0")
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            # First packet: val=1 (from level=256)
            pkt1 = _recv_pkt(conn)
            self.assertIsNotNone(pkt1)
            self.assertEqual(pkt1[0], RP_CMD_INTERRUPT)
            self.assertEqual(pkt1[5][20], 1)

            # Second packet must be val=0 (level=255 was deduplicated by cache)
            pkt2 = _recv_pkt(conn)
            self.assertIsNotNone(pkt2)
            self.assertEqual(pkt2[0], RP_CMD_INTERRUPT)
            self.assertEqual(pkt2[5][20], 0)
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                           "rp-chan0=0,num-gpios=2",
            ],
            qtest, peer,
        )

    def test_fatal_error_flushes_stderr_and_exits(self):
        """Fatal protocol errors from rp_protocol_thread flush stderr and exit(1)."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-fatal-{time.monotonic_ns()}.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            # Send incompatible major version (99.0) to trigger rp_fatal_error.
            hbody = struct.pack(">HHIHH", 99, 0, 32, 0, 0)
            conn.sendall(struct.pack(">5I", RP_CMD_HELLO, len(hbody), 1, 0, 0) +
                         hbody)
            proc.wait(timeout=4)
            _, err = proc.communicate(timeout=2)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Bad version", err)
        finally:
            if conn is not None:
                conn.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            srv.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)

    def test_memory_master_max_access_size_and_map_overflow(self):
        """Reject non-power-of-2 max-access-size and overflowing map ranges."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "rp-chan0=0,max-access-size=6"],
            "must be a power of 2",
        )
        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "rp-chan0=0,map-num=2,"
                        "map-offset=0xfffffffffffff000,map-size=0x2000"],
            "overflows",
        )

    def test_peer_sync_request_immediate_response(self):
        """Incoming peer RP_CMD_SYNC requests reply immediately with real vmclk."""
        self.require_device("remote-port")
        clock_ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            qt.cmd("clock_step 123456")
            clock_ready.set()
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            self.assertTrue(clock_ready.wait(timeout=4))
            future_ts = 10_000_000_000
            sbody = struct.pack(">Q", future_ts)
            conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody), 1701,
                                     0, 0) + sbody)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_SYNC)
            self.assertEqual(rsp[2], 1701)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            self.assertEqual(struct.unpack(">Q", rsp[5][:8])[0], 123456)
            done.set()

        self._run_with_qtest_and_peer([], qtest, peer)

    def test_wait_hello_delayed_handshake_and_mmio(self):
        """Memory-master access waits for HELLO after reset and succeeds once received."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-hello-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-hello-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        errors = []
        done = threading.Event()

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                # Delay HELLO so qtest readl enters rp_wait_hello() first.
                time.sleep(0.25)
                _send_hello(conn)
                req = _recv_pkt(conn)
                self.assertIsNotNone(req)
                self.assertEqual(req[0], RP_CMD_READ)
                ts, _, addr, length, _, _, _, _ = _unpack_busaccess_ext(req[5])
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, req[2], RP_PKT_FLAGS_RESPONSE, req[4],
                    addr=addr, length=length,
                    data=struct.pack("<I", 0x55aa1234), ts=ts,
                ))
                done.wait(timeout=4)
                conn.close()
            except Exception as exc:
                errors.append(exc)

        t = threading.Thread(target=peer)
        t.start()
        qt = None
        try:
            for _ in range(50):
                if os.path.exists(qt_sock):
                    break
                time.sleep(0.05)
            qconn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qconn.settimeout(4)
            qconn.connect(qt_sock)
            qt = _QTestClient(qconn)
            self.assertEqual(qt.readl(0xf0000000), 0x55aa1234)
            done.set()
        finally:
            if qt is not None:
                qt._conn.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t.join(timeout=4)
            srv.close()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)
        self.assertEqual(errors, [])

    def test_memory_master_map_num_limit(self):
        """map-num > QDEV_MAX_MMIO must fail realize cleanly instead of aborting."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        self._assert_realize_error(
            ["-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                        "rp-chan0=0,map-num=33,map-offset=0xf0000000,"
                        "map-size=0x1000"],
            "exceeds QDEV_MAX_MMIO",
        )

    def test_link_properties_immutable_after_realize(self):
        """rp-adaptor0 links must reject post-realize changes."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")
        self.require_device("remote-port-gpio")
        self.require_device("remote-port-pci-device")

        sock_path = self._sock_path(f"rp-link-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-link-{time.monotonic_ns()}.sock")
        for p in (sock_path, qmp_path):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-master,id=mm0,rp-adaptor0=rp0,rp-chan0=0",
            "-device", "remote-port-memory-slave,id=ms0,rp-adaptor0=rp0,rp-chan0=1",
            "-device", "remote-port-gpio,id=gpio0,rp-adaptor0=rp0,rp-chan0=2",
            "-device", "remote-port-pci-device,id=pci0,rp-adaptor0=rp0,rp-chan0=10",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        qmp = None
        try:
            for _ in range(50):
                if os.path.exists(qmp_path):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            for path, prop in (
                ("/machine/peripheral/mm0", "rp-adaptor0"),
                ("/machine/peripheral/ms0", "rp-adaptor0"),
                ("/machine/peripheral/gpio0", "rp-adaptor0"),
                ("/machine/peripheral/pci0", "rp-adaptor0"),
            ):
                cmd = (
                    f'{{"execute":"qom-set","arguments":'
                    f'{{"path":"{path}","property":"{prop}","value":""}}}}\n'
                ).encode()
                qmp.sendall(cmd)
                resp = qmp.recv(4096).decode()
                self.assertIn('"error"', resp,
                              f"Expected error setting {path}.{prop}: {resp}")
        finally:
            if qmp is not None:
                qmp.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            srv.close()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)

    def test_gpio_nonposted_mismatched_cmd_and_cache(self):
        """Non-posted GPIO must reject mismatched response cmd and skip IDs on cache hits."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        rp_sock = self._sock_path(f"rp-gcmd-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-gcmd-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-d", "guest_errors",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                       "rp-chan0=0,num-gpios=2,posted-updates=false",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

        errors = []
        hello_done = threading.Event()
        peer_done = threading.Event()
        qtest_done = threading.Event()

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)
                hello_done.set()

                # First IRQ update (val=1): reply with mismatched RP_CMD_SYNC
                pkt1 = _recv_pkt(conn)
                self.assertIsNotNone(pkt1)
                self.assertEqual(pkt1[0], RP_CMD_INTERRUPT)
                self.assertEqual(pkt1[3] & RP_PKT_FLAGS_POSTED, 0)
                sbody = struct.pack(">Q", 0)
                conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody),
                                         pkt1[2], RP_PKT_FLAGS_RESPONSE,
                                         pkt1[4]) + sbody)

                # Retry val=1 after mismatched response: cache was not populated
                pkt2 = _recv_pkt(conn)
                self.assertIsNotNone(pkt2)
                self.assertEqual(pkt2[0], RP_CMD_INTERRUPT)
                self.assertEqual(pkt2[2], pkt1[2] + 1)
                conn.sendall(_pack_interrupt(pkt2[2], RP_PKT_FLAGS_RESPONSE,
                                             pkt2[4], line=0, val=1))

                # Subsequent val=0 after a cached val=1: cache hit must not burn an ID
                pkt3 = _recv_pkt(conn)
                self.assertIsNotNone(pkt3)
                self.assertEqual(pkt3[0], RP_CMD_INTERRUPT)
                self.assertEqual(pkt3[2], pkt2[2] + 1)
                conn.sendall(_pack_interrupt(pkt3[2], RP_PKT_FLAGS_RESPONSE,
                                             pkt3[4], line=0, val=0))
                peer_done.set()
                qtest_done.wait(timeout=4)
                conn.close()
            except Exception as exc:
                errors.append(exc)
                hello_done.set()

        t = threading.Thread(target=peer)
        t.start()
        qt = None
        stderr_out = ""
        try:
            for _ in range(50):
                if os.path.exists(qt_sock):
                    break
                time.sleep(0.05)
            qconn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qconn.settimeout(4)
            qconn.connect(qt_sock)
            qt = _QTestClient(qconn)
            self.assertTrue(hello_done.wait(timeout=4))
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            # Mismatched response must not cache val=1, so retry sends a packet.
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            # Duplicate value after valid ACK must hit cache without allocating a packet ID.
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 0")
            self.assertTrue(peer_done.wait(timeout=4))
            qtest_done.set()
        finally:
            qtest_done.set()
            if qt is not None:
                qt._conn.close()
            proc.terminate()
            try:
                _, stderr_out = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_out = proc.communicate()
            t.join(timeout=4)
            srv.close()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

        self.assertEqual(errors, [])
        self.assertIn("Unexpected response cmd=", stderr_out)

    def test_pci_bar_count_overflow_rejected(self):
        """nr-io-bars + nr-mm-bars uint32 wraparound must fail realize cleanly."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-io-bars=4294967295,nr-mm-bars=2,bar-size0=0x100"],
            "Too many BARs",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-io-bars=2,nr-mm-bars=4294967295,bar-size0=0x100"],
            "Too many BARs",
        )

    def test_dma_read_max_pkt_len_boundary(self):
        """DMA reads near RP_MAX_PKT_LEN must account for header overhead."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")
        self.require_device("remote-port-pci-device")

        rp_max_pkt_len = 64 * 1024 * 1024
        # Without subtracting sizeof(rp_pkt_busaccess_ext_base) (80 bytes),
        # this length would pass the check and emit hdr.len > RP_MAX_PKT_LEN.
        oversized_len = rp_max_pkt_len - 20

        def peer(conn):
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # 1. remote-port-memory-slave (dev=0)
            # 2. remote-port-pci-device DMA channel (dev=10 + RP_PCI_DEV_DMA)
            for pid, dev in ((901, 0), (902, 10 + RP_PCI_DEV_DMA)):
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, pid, 0, dev,
                    addr=0x1000, length=oversized_len,
                ))
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual(rsp[0], RP_CMD_READ)
                self.assertEqual(rsp[2], pid)
                self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
                self.assertLessEqual(rsp[1], rp_max_pkt_len)
                self.assertEqual(rsp[1], 60)
                attrs = struct.unpack(">Q", rsp[5][8:16])[0]
                self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)

        self._run_with_peer(
            [
                "-S",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,rp-chan0=10",
            ],
            peer,
        )

    def test_wait_hello_after_unrealize_no_crash(self):
        """MMIO access after unrealizing remote-port before HELLO must not abort."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-whu-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-whu-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-whu-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock, qmp_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-master,id=mm0,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

        conn = None
        qmp = None
        qt = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            # Intentionally do NOT reply with peer HELLO so hello_received=false.

            for _ in range(50):
                if os.path.exists(qmp_sock) and os.path.exists(qt_sock):
                    break
                time.sleep(0.05)

            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)
            qmp.sendall(
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n'
            )
            resp = qmp.recv(4096).decode()
            self.assertIn('"return"', resp)

            qconn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qconn.settimeout(4)
            qconn.connect(qt_sock)
            qt = _QTestClient(qconn)
            # Must fail gracefully with MEMTX_ERROR (no mutex-destroyed abort).
            qt.readl(0xf0000000)
            self.assertIsNone(proc.poll())
        finally:
            if qt is not None:
                qt._conn.close()
            if qmp is not None:
                qmp.close()
            if conn is not None:
                conn.close()
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            srv.close()
            for path in (rp_sock, qt_sock, qmp_sock):
                if os.path.exists(path):
                    os.unlink(path)

    def test_dev_register_unregister_concurrent_responses(self):
        """Concurrent device unrealize/realize with peer responses must stay race-free."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = self._sock_path(f"rp-devrace-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-devrace-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qmp_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-slave,id=ms0,rp-adaptor0=rp0,rp-chan0=0",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        errors = []
        hello_done = threading.Event()
        stop_flood = threading.Event()
        peer_done = threading.Event()

        def peer():
            conn = None
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)
                hello_done.set()

                # Stream unsolicited response packets targeting dev=0 while the
                # main thread toggles ms0 realized state (register/unregister).
                pid = 5000
                while not stop_flood.is_set():
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, 0,
                        addr=0x1000, length=4,
                    ))
                    pid += 1
                    time.sleep(0.002)

                # Verify protocol thread is still healthy via RP_CMD_SYNC.
                sbody = struct.pack(">Q", 777)
                conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody),
                                         99999, 0, 0) + sbody)
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 99999))
                self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
                peer_done.set()
            except Exception as exc:
                errors.append(exc)
                hello_done.set()
            finally:
                if conn is not None:
                    conn.close()

        t = threading.Thread(target=peer)
        t.start()
        qmp = None
        try:
            self.assertTrue(hello_done.wait(timeout=4))
            for _ in range(50):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            for _ in range(5):
                for val in ("false", "true"):
                    cmd = (
                        f'{{"execute":"qom-set","arguments":'
                        f'{{"path":"/machine/peripheral/ms0",'
                        f'"property":"realized","value":{val}}}}}\n'
                    ).encode()
                    qmp.sendall(cmd)
                    resp = qmp.recv(4096).decode()
                    self.assertIn('"return"', resp, f"Unexpected QMP resp: {resp}")
            stop_flood.set()
            self.assertTrue(peer_done.wait(timeout=4))
        finally:
            stop_flood.set()
            if qmp is not None:
                qmp.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t.join(timeout=4)
            srv.close()
            for path in (rp_sock, qmp_sock):
                if os.path.exists(path):
                    os.unlink(path)

        self.assertEqual(errors, [])

    def test_reentrant_dma_read_preserves_outer_response(self):
        """Re-entrant DMA reads on the same device must not corrupt s->rsp."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            # Seed RAM with a distinct pattern for the inner DMA read
            for off in range(0, 4096, 4):
                qt.writel(0x140000 + off, 0xdeadbeef)
            ready.set()
            self.assertTrue(done.wait(timeout=5))

        def peer(conn):
            self.assertTrue(ready.wait(timeout=5))
            # Outer DMA read on dev=1 targets the memory-master MMIO window,
            # forcing rp_cmd_rw() -> rp_mm_access() -> rp_dev_wait_slot().
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 910, 0, 1, addr=0xf0000000, length=4,
            ))
            mmio_pkt = _recv_pkt(conn)
            self.assertIsNotNone(mmio_pkt)
            self.assertEqual((mmio_pkt[0], mmio_pkt[4]), (RP_CMD_READ, 0))
            ts, _, maddr, mlen, _, _, _, _ = _unpack_busaccess_ext(mmio_pkt[5])

            # While outer DMA read is suspended inside rp_dev_wait_slot(),
            # issue a larger inner DMA read on the SAME slave (dev=1) to force
            # reallocation and overwrite of s->rsp if shared across re-entry.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 911, 0, 1, addr=0x140000, length=4096,
            ))
            inner_rsp = _recv_pkt(conn)
            self.assertIsNotNone(inner_rsp)
            self.assertEqual((inner_rsp[0], inner_rsp[2]), (RP_CMD_READ, 911))
            _, _, _, ilen, _, _, idata, _ = _unpack_busaccess_ext(inner_rsp[5])
            self.assertEqual(ilen, 4096)
            self.assertEqual(idata[:4], struct.pack("<I", 0xdeadbeef))

            # Now complete the MMIO read with a distinct value and verify the
            # outer DMA read response returns it intact.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, mmio_pkt[2], RP_PKT_FLAGS_RESPONSE, mmio_pkt[4],
                maddr, mlen, data=struct.pack("<I", 0x11223344), ts=ts,
            ))
            outer_rsp = _recv_pkt(conn)
            self.assertIsNotNone(outer_rsp)
            self.assertEqual((outer_rsp[0], outer_rsp[2]), (RP_CMD_READ, 910))
            _, _, _, olen, _, _, odata, _ = _unpack_busaccess_ext(outer_rsp[5])
            self.assertEqual(olen, 4)
            self.assertEqual(odata, struct.pack("<I", 0x11223344))
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,"
                           "rp-chan0=1",
            ],
            qtest, peer,
        )


    def test_peer_sync_past_timestamp_handled_in_protocol_thread(self):
        """Past peer RP_CMD_SYNC under icount must not wrap diff<0 to unsigned."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-past-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        errors = []
        done = threading.Event()

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Wait briefly so icount virtual clock advances past 0
                time.sleep(0.05)

                # Send a sync request with timestamp=0 (behind current vmclk)
                sbody = struct.pack(">Q", 0)
                conn.sendall(struct.pack(">5I", RP_CMD_SYNC, len(sbody), 1702,
                                         0, 0) + sbody)
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual(rsp[0], RP_CMD_SYNC)
                self.assertEqual(rsp[2], 1702)
                self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
                self.assertGreaterEqual(struct.unpack(">Q", rsp[5][:8])[0], 0)
                conn.close()
                done.set()
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        thread = threading.Thread(target=peer)
        thread.start()
        time.sleep(0.1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=0",
            "-display", "none", "-nodefaults",
            "-trace", "rp_process",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000000",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        thread.join(timeout=6)
        proc.terminate()
        _, stderr = proc.communicate(timeout=3)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())
        stderr_text = stderr.decode("utf-8", errors="replace")
        self.assertNotIn("cmd=0x6", stderr_text,
                         f"Past sync was deferred to rp_process: {stderr_text}")


    def test_try_write_partial_write_does_not_block_protocol_thread(self):
        """Partial write in rp_try_write() must defer tail flush instead of blocking RX."""
        self.require_device("remote-port")
        tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_s.bind(("127.0.0.1", 0))
        port = tmp_s.getsockname()[1]
        tmp_s.close()

        qt_sock = self._sock_path(f"qt-pw-{time.monotonic_ns()}.sock")
        if os.path.exists(qt_sock):
            os.unlink(qt_sock)

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        trace_log = tempfile.TemporaryFile()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-trace", "rp_process",
            "-chardev", f"socket,id=rpc,host=127.0.0.1,port={port},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=on",
        ], stdout=subprocess.PIPE, stderr=trace_log)

        rp_conn = qt_conn = None
        try:
            qt_srv.settimeout(5)
            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)

            rp_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            rp_conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            rp_conn.settimeout(4)
            for _ in range(50):
                try:
                    rp_conn.connect(("127.0.0.1", port))
                    break
                except OSError:
                    time.sleep(0.05)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn, pkt_id=1)

            # Flood past-timestamp SYNC packets without draining responses so
            # QEMU's TCP send buffer saturates and hits a partial write in
            # rp_try_write().
            rp_conn.setblocking(False)
            sent_pkts = 0
            pending_send = b""
            t0 = time.monotonic()
            while time.monotonic() - t0 < 2.0:
                pkt = _pack_sync(100 + sent_pkts, 0, 0, 0)
                try:
                    n = rp_conn.send(pkt)
                    if n < len(pkt):
                        pending_send = pkt[n:]
                        sent_pkts += 1
                        break
                    sent_pkts += 1
                except BlockingIOError:
                    break

            self.assertGreater(sent_pkts, 0)

            # Drain all responses while finishing any partial client send so
            # wire framing stays aligned. Verify every SYNC response arrives
            # intact with exact sequential IDs.
            expected_bytes = sent_pkts * 28
            rx = bytearray()
            deadline = time.monotonic() + 10.0
            while len(rx) < expected_bytes and time.monotonic() < deadline:
                if pending_send:
                    try:
                        n = rp_conn.send(pending_send)
                        pending_send = pending_send[n:]
                    except BlockingIOError:
                        pass
                try:
                    chunk = rp_conn.recv(65536)
                    if not chunk:
                        break
                    rx.extend(chunk)
                except BlockingIOError:
                    time.sleep(0.005)

            self.assertEqual(pending_send, b"", "Failed to finish partial peer send")
            self.assertEqual(
                len(rx), expected_bytes,
                f"Expected {expected_bytes} response bytes ({sent_pkts} SYNCs), got {len(rx)}",
            )

            for i in range(sent_pkts):
                off = i * 28
                cmd, length, pkt_id, flags, dev = struct.unpack_from(">IIIII", rx, off)
                self.assertEqual(cmd, RP_CMD_SYNC)
                self.assertEqual(length, 8)
                self.assertEqual(pkt_id, 100 + i)
                self.assertTrue(flags & RP_PKT_FLAGS_RESPONSE)
                self.assertEqual(dev, 0)

            rp_conn.close()
            rp_conn = None
            qt_conn.close()
            qt_conn = None
            proc.terminate()
            proc.communicate(timeout=5)
            trace_log.seek(0)
            err_s = trace_log.read().decode("utf-8", errors="replace")
            self.assertIn(
                "cmd=0x6", err_s,
                "Expected subsequent SYNCs to defer to rp_process under backpressure "
                "instead of blocking rp_protocol_thread in rp_try_write()",
            )
        finally:
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            qt_srv.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            trace_log.close()
            if os.path.exists(qt_sock):
                os.unlink(qt_sock)

    def test_dma_stream_width_gt_len_single_transaction(self):
        """DMA with stream_width > len must not be split into 1-byte accesses."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        mmio_base = 0xF0000000

        def qtest(qt):
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            # Send a 4-byte DMA write with stream_width=64 to MMIO backed by chan 0
            payload = struct.pack("<I", 0xCAFEBABE)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 1801, 0, 1, mmio_base, 4,
                stream_width=64, data=payload,
            ))

            mmio_writes = []
            dma_rsp = None
            while dma_rsp is None:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and not (flags & RP_PKT_FLAGS_RESPONSE) and dev == 0:
                    ts, attrs, addr, alen, width, sw, wdata, _ = _unpack_busaccess_ext(body)
                    mmio_writes.append((addr, alen, wdata))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        ts=ts, width=width,
                    ))
                elif cmd == RP_CMD_WRITE and (flags & RP_PKT_FLAGS_RESPONSE) and pid == 1801:
                    dma_rsp = pkt

            self.assertEqual(len(mmio_writes), 1,
                             f"Expected 1 coalesced 4-byte write, got {mmio_writes}")
            self.assertEqual(mmio_writes[0], (mmio_base, 4, payload))
            done.set()

        self._run_with_qtest_and_peer([
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                       f"map-num=1,map-offset=0x{mmio_base:x},map-size=0x1000",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], qtest, peer)


    def test_unrealize_during_partial_read_clean_exit(self):
        """Unrealizing during a partial packet read must exit cleanly, not _exit(1)."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-partial-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-partial-{time.monotonic_ns()}.sock")
        for path in (sock_path, qmp_path):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        conn = None
        qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # Send only 10 of 20 header bytes so rp_recv() blocks mid-read.
            conn.sendall(b"\x00" * 10)
            time.sleep(0.15)

            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            qmp.sendall(
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n'
            )
            resp = qmp.recv(4096).decode()
            self.assertIn('"return": {}', resp)

            qmp.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            if qmp is not None:
                qmp.close()
            if conn is not None:
                conn.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stderr is not None:
                proc.stderr.close()
            srv.close()
            for path in (sock_path, qmp_path):
                if os.path.exists(path):
                    os.unlink(path)


    def test_gpio_nonposted_waits_for_hello(self):
        """GPIO with posted-updates=off must wait for peer HELLO instead of degrading to posted."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        rp_sock = self._sock_path(f"rp-gpio-hello-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-gpio-hello-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                       "rp-chan0=0,num-gpios=2,posted-updates=off",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        errors = []
        hello_rx = threading.Event()
        irq_sent = threading.Event()
        qtest_done = threading.Event()
        done = threading.Event()

        def peer():
            conn = None
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                hello_rx.set()

                # Delay peer HELLO until qtest has issued set_irq_in
                self.assertTrue(irq_sent.wait(timeout=4))
                time.sleep(0.15)
                _send_hello(conn)

                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_INTERRUPT)
                self.assertEqual(pkt[3] & RP_PKT_FLAGS_POSTED, 0,
                                 "posted-updates=off degraded to posted before HELLO")
                ts, vec, line, val = struct.unpack(">QQIB", pkt[5])
                self.assertEqual((line, val), (0, 1))
                conn.sendall(_pack_interrupt(pkt[2], RP_PKT_FLAGS_RESPONSE,
                                             pkt[4], line, val, vec, ts))
                done.set()
                qtest_done.wait(timeout=4)
            except Exception as exc:
                errors.append(exc)
            finally:
                if conn is not None:
                    conn.close()
                srv.close()

        t_peer = threading.Thread(target=peer)
        t_peer.start()
        qt_conn = None
        try:
            self.assertTrue(hello_rx.wait(timeout=5))
            deadline = time.time() + 5
            while time.time() < deadline and not os.path.exists(qt_sock):
                time.sleep(0.02)
            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)
            irq_sent.set()
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            done.wait(timeout=4)
        finally:
            qtest_done.set()
            if qt_conn is not None:
                qt_conn.close()
            t_peer.join(timeout=5)
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
            for path in (rp_sock, qt_sock):
                if os.path.exists(path):
                    os.unlink(path)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())


    def test_gpio_posted_waits_for_hello(self):
        """GPIO with default posted-updates=on must wait for peer HELLO."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        rp_sock = self._sock_path(f"rp-gpio-posted-hello-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-gpio-posted-hello-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                       "rp-chan0=0,num-gpios=2",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        errors = []
        hello_rx = threading.Event()
        irq_sent = threading.Event()
        qtest_done = threading.Event()
        done = threading.Event()

        def peer():
            conn = None
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                hello_rx.set()

                # Delay peer HELLO until qtest has issued set_irq_in
                self.assertTrue(irq_sent.wait(timeout=4))
                ready, _, _ = select.select([conn], [], [], 0.15)
                self.assertEqual(ready, [],
                                 "posted GPIO update sent before peer HELLO")
                _send_hello(conn)

                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_INTERRUPT)
                self.assertNotEqual(pkt[3] & RP_PKT_FLAGS_POSTED, 0,
                                    "default posted-updates must set posted flag")
                ts, vec, line, val = struct.unpack(">QQIB", pkt[5])
                self.assertEqual((line, val), (0, 1))
                done.set()
                qtest_done.wait(timeout=4)
            except Exception as exc:
                errors.append(exc)
            finally:
                if conn is not None:
                    conn.close()
                srv.close()

        t_peer = threading.Thread(target=peer)
        t_peer.start()
        qt_conn = None
        try:
            self.assertTrue(hello_rx.wait(timeout=5))
            deadline = time.time() + 5
            while time.time() < deadline and not os.path.exists(qt_sock):
                time.sleep(0.02)
            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)
            irq_sent.set()
            qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            done.wait(timeout=4)
        finally:
            qtest_done.set()
            if qt_conn is not None:
                qt_conn.close()
            t_peer.join(timeout=5)
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
            for path in (rp_sock, qt_sock):
                if os.path.exists(path):
                    os.unlink(path)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())


    def test_pre_hello_packets_rejected(self):
        """Non-HELLO packets received before peer HELLO must be rejected."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = self._sock_path(f"rp-prehello-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)

            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)

            # Send a posted DMA write BEFORE sending peer HELLO.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 1901, RP_PKT_FLAGS_POSTED, 0,
                0x100000, 4, data=struct.pack("<I", 0xDEADBEEF),
            ))

            # Complete HELLO handshake, then write 0x12345678 at 0x100004.
            _send_hello(conn)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 1902, 0, 0,
                0x100004, 4, data=struct.pack("<I", 0x12345678),
            ))
            wrsp = _recv_pkt(conn)
            self.assertIsNotNone(wrsp)
            self.assertEqual(wrsp[2], 1902)

            # Read back 8 bytes at 0x100000: pre-HELLO write must not have landed.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 1903, 0, 0, 0x100000, 8,
            ))
            rrsp = _recv_pkt(conn)
            self.assertIsNotNone(rrsp)
            self.assertEqual(rrsp[2], 1903)
            _, _, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rrsp[5])
            w0, w1 = struct.unpack("<II", rdata)
            self.assertEqual(w0, 0, "Pre-HELLO DMA write modified guest RAM")
            self.assertEqual(w1, 0x12345678)
        finally:
            if conn is not None:
                conn.close()
            srv.close()
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)


    def test_gpio_rx_interrupt_normalizes_nonzero_val(self):
        """Incoming RP_CMD_interrupt must normalize non-zero val to 1 for qemu_set_irq."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        intercept_ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            qt.cmd("irq_intercept_out /machine/peripheral/rpg0")
            intercept_ready.set()
            self.assertTrue(done.wait(timeout=4))
            # Sync with QEMU and collect all queued IRQ lines until OK.
            qt._f.write(b"clock_step 1\n")
            irqs = []
            while True:
                line = qt._f.readline().decode().strip()
                if line.startswith("OK"):
                    break
                irqs.append(line)
            self.assertEqual(irqs, ["IRQ raise 0", "IRQ lower 0"],
                             f"Non-normalized val caused spurious IRQ edges: {irqs}")

        def peer(conn):
            self.assertTrue(intercept_ready.wait(timeout=4))
            # Send val=2 then val=3 (both logical high), then val=0 (low).
            for pid, val in ((2001, 2), (2002, 3), (2003, 0)):
                conn.sendall(_pack_interrupt(pid, 0, 0, line=0, val=val))
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual(rsp[0], RP_CMD_INTERRUPT)
                self.assertEqual(rsp[2], pid)
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                           "rp-chan0=0,num-gpios=2",
            ],
            qtest, peer,
        )


    def test_re_realize_resets_state_and_rehandshakes(self):
        """Re-realizing remote-port must reset state, re-handshake, and unrealize cleanly."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-rerealize-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-rerealize-{time.monotonic_ns()}.sock")
        for p in (sock_path, qmp_path):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path},server=on,wait=on",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def qmp_call(qmp_sock, payload):
            qmp_sock.sendall(payload)
            buf = b""
            while True:
                chunk = qmp_sock.recv(4096)
                self.assertTrue(chunk, "QMP closed unexpectedly")
                buf += chunk
                for line in buf.splitlines():
                    obj = json.loads(line.decode())
                    if "return" in obj or "error" in obj:
                        return obj

        c1 = c2 = qmp = None
        try:
            for _ in range(100):
                if os.path.exists(sock_path):
                    break
                time.sleep(0.05)
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(4)
            c1.connect(sock_path)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)

            for _ in range(100):
                if os.path.exists(qmp_path):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            self.assertIn("return", qmp_call(qmp, b'{"execute":"qmp_capabilities"}\n'))

            # First unrealize
            r = qmp_call(
                qmp,
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n',
            )
            self.assertIn("return", r)
            c1.close()
            c1 = None

            # Re-realize, reconnect peer, and reset to trigger rp_reset()
            r = qmp_call(
                qmp,
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":true}}\n',
            )
            self.assertIn("return", r)

            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(4)
            c2.connect(sock_path)
            time.sleep(0.1)

            r = qmp_call(qmp, b'{"execute":"system_reset"}\n')
            self.assertIn("return", r)

            # Must send a fresh HELLO and accept peer HELLO with caps again.
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2)
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)

            # Verify new protocol thread is alive by exchanging a SYNC packet.
            c2.sendall(_pack_sync(2101, 0, 0, 1000))
            sync_rsp = _recv_pkt(c2)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual(sync_rsp[0], RP_CMD_SYNC)
            self.assertEqual(sync_rsp[2], 2101)
            self.assertTrue(sync_rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Second unrealize must not double-join or crash.
            r = qmp_call(
                qmp,
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n',
            )
            self.assertIn("return", r)

            qmp.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            for s in (qmp, c1, c2):
                if s is not None:
                    s.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)


    def test_memory_master_and_gpio_unrealize_and_reject_re_realize(self):
        """memory-master and gpio must unrealize cleanly and reject re-realize."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-gpio")

        sock_path = self._sock_path(f"rp-mmgpio-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-mmgpio-{time.monotonic_ns()}.sock")
        for p in (sock_path, qmp_path):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-master,id=rpmm0,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=17,map-offset=0xf0000000,"
                       "map-size=0x1000",
            "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                       "rp-chan0=1,num-gpios=2",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def qmp_call(qmp_sock, obj):
            qmp_sock.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while True:
                chunk = qmp_sock.recv(4096)
                self.assertTrue(chunk, "QMP closed unexpectedly")
                buf += chunk
                for line in buf.splitlines():
                    res = json.loads(line.decode())
                    if "return" in res or "error" in res:
                        return res

        conn = qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_path):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            self.assertIn("return", qmp_call(qmp, {"execute": "qmp_capabilities"}))

            # memory-master: unrealize must unmap cleanly without crashing,
            # and re-realize must fail cleanly without overflowing QDEV_MAX_MMIO.
            r = qmp_call(qmp, {
                "execute": "qom-set",
                "arguments": {
                    "path": "/machine/peripheral/rpmm0",
                    "property": "realized",
                    "value": False,
                },
            })
            self.assertIn("return", r)
            r = qmp_call(qmp, {
                "execute": "qom-set",
                "arguments": {
                    "path": "/machine/peripheral/rpmm0",
                    "property": "realized",
                    "value": True,
                },
            })
            self.assertIn("error", r)
            self.assertIn("cannot be re-realized", r["error"]["desc"])

            # gpio: record IRQ/GPIO properties before unrealize, verify
            # re-realize is rejected and property count does not grow.
            before = sorted(
                x["name"] for x in qmp_call(qmp, {
                    "execute": "qom-list",
                    "arguments": {"path": "/machine/peripheral/rpg0"},
                })["return"]
                if "irq" in x["name"] or "gpio" in x["name"]
            )
            r = qmp_call(qmp, {
                "execute": "qom-set",
                "arguments": {
                    "path": "/machine/peripheral/rpg0",
                    "property": "realized",
                    "value": False,
                },
            })
            self.assertIn("return", r)
            r = qmp_call(qmp, {
                "execute": "qom-set",
                "arguments": {
                    "path": "/machine/peripheral/rpg0",
                    "property": "realized",
                    "value": True,
                },
            })
            self.assertIn("error", r)
            self.assertIn("cannot be re-realized", r["error"]["desc"])
            after = sorted(
                x["name"] for x in qmp_call(qmp, {
                    "execute": "qom-list",
                    "arguments": {"path": "/machine/peripheral/rpg0"},
                })["return"]
                if "irq" in x["name"] or "gpio" in x["name"]
            )
            self.assertEqual(before, after)

            qmp.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            for s in (qmp, conn):
                if s is not None:
                    s.close()
            srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)


    def test_gpio_removed_unused_cell_offset_property(self):
        """Removed no-op cell-offset-irq-num property must be rejected."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")
        self._assert_realize_error(
            ["-device", "remote-port-gpio,rp-adaptor0=rp0,cell-offset-irq-num=1"],
            "Property 'remote-port-gpio.cell-offset-irq-num' not found",
        )


    def test_unrealize_with_active_sync_timer(self):
        """Unrealizing remote-port with sync=on must stop ptimer before teardown."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-synctimer-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-synctimer-{time.monotonic_ns()}.sock")
        for p in (sock_path, qmp_path):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=on,sync-quantum=100000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_path):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            qmp.sendall(
                b'{"execute":"qom-set","arguments":'
                b'{"path":"/machine/peripheral/rp0",'
                b'"property":"realized","value":false}}\n'
            )
            resp = qmp.recv(4096).decode()
            self.assertIn('"return": {}', resp)

            qmp.sendall(b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            for s in (qmp, conn):
                if s is not None:
                    s.close()
            srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)

    def test_dma_memtxattrs_vtd_requester_id_and_phys_addr(self):
        """DMA MemTxAttrs must clear unspecified, default PCI BDF, and map PHYS_ADDR."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("remote-port-memory-slave")
        self.require_device("intel-iommu")

        ir_ready = threading.Event()
        phase1_done = threading.Event()
        irte_updated = threading.Event()
        peer_done = threading.Event()

        ir_table_gpa = 0x100000
        dmar_base = 0xfed90000
        dmar_gcmd = dmar_base + 0x18
        dmar_irta = dmar_base + 0xb8
        vtd_gcmd_sirtp = 1 << 24
        vtd_gcmd_ire = 1 << 25
        # IRTE 0: present=1, vector=0x40; hi: VTD_SVT_ALL=1 (bit 18), sid_q=0
        irte_lo = 0x00400001
        irte_hi_bad_sid = (1 << 18) | 0x0099
        irte_hi_pci_bdf = (1 << 18) | 0x0020  # 00:04.0

        def qtest(qt):
            # Enable Bus Master on 00:04.0 (BDF 0x0020)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)

            # Program VT-d Interrupt Remapping Table with mismatched SID 0x0099
            qt.writel(ir_table_gpa, irte_lo)
            qt.writel(ir_table_gpa + 4, 0)
            qt.writel(ir_table_gpa + 8, irte_hi_bad_sid)
            qt.writel(ir_table_gpa + 12, 0)

            qt.writel(dmar_irta, ir_table_gpa)
            qt.writel(dmar_irta + 4, 0)
            qt.writel(dmar_gcmd, vtd_gcmd_sirtp)
            qt.writel(dmar_gcmd, vtd_gcmd_sirtp | vtd_gcmd_ire)

            ir_ready.set()
            self.assertTrue(phase1_done.wait(timeout=4))

            # Update IRTE 0 to match 00:04.0 (BDF 0x0020)
            qt.writel(ir_table_gpa + 8, irte_hi_pci_bdf)
            qt.writel(dmar_gcmd, vtd_gcmd_sirtp | vtd_gcmd_ire)
            irte_updated.set()

            self.assertTrue(peer_done.wait(timeout=4))

        def dma_write_resp(conn, pkt_id, dev, addr, master_id=0,
                           attrs=RP_BUS_ATTR_EXT_BASE):
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt_id, 0, dev, addr, 4,
                attrs=attrs, data=b"\x00\x00\x00\x00", master_id=master_id,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, pkt_id))
            _, rsp_attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            return (rsp_attrs >> 8) & 0xf

        def peer(conn):
            self.assertTrue(ir_ready.wait(timeout=4))

            # 1. PCI DMA write with master_id=0 must use BDF 0x0020 (not 0x0099)
            resp = dma_write_resp(conn, 3001, RP_PCI_DEV_DMA, 0xfee00018,
                                  master_id=0)
            self.assertEqual(resp, RP_RESP_BUS_GENERIC_ERROR,
                             "PCI DMA with mismatched IRTE SID must fail")
            phase1_done.set()

            self.assertTrue(irte_updated.wait(timeout=4))

            # 2. PCI DMA write with master_id=0 now matches IRTE SID 0x0020
            resp = dma_write_resp(conn, 3002, RP_PCI_DEV_DMA, 0xfee00018,
                                  master_id=0)
            self.assertEqual(resp, RP_RESP_OK,
                             "PCI DMA with matching PCI BDF must succeed")

            # 3. By default (use-rp-requester-id=off), non-zero master_id
            # (e.g. AXI ARID/AWID from libsystemctlm-soc) must NOT override BDF
            resp = dma_write_resp(conn, 3003, RP_PCI_DEV_DMA, 0xfee00018,
                                  master_id=0x0055)
            self.assertEqual(resp, RP_RESP_OK,
                             "PCI DMA with non-zero AXI master_id must keep PCI BDF by default")

            # 4. RP_BUS_ATTR_PHYS_ADDR maps to PCI_AT_TRANSLATED, rejected by IR
            resp = dma_write_resp(
                conn, 3004, RP_PCI_DEV_DMA, 0xfee00018, master_id=0,
                attrs=RP_BUS_ATTR_EXT_BASE | RP_BUS_ATTR_PHYS_ADDR,
            )
            self.assertEqual(resp, RP_RESP_BUS_GENERIC_ERROR,
                             "PCI DMA with PHYS_ADDR must be rejected by VT-d IR")

            # 5. memory-slave targeting vtd-ir[0] (mapped at its mr->addr 0xfee00000)
            resp = dma_write_resp(conn, 3005, 50, 0xfee00018, master_id=0x0099)
            self.assertEqual(resp, RP_RESP_BUS_GENERIC_ERROR,
                             "memory-slave DMA with wrong master_id must fail")

            resp = dma_write_resp(conn, 3006, 50, 0xfee00018, master_id=0x0020)
            self.assertEqual(resp, RP_RESP_OK,
                             "memory-slave DMA with matching master_id must succeed")

            resp = dma_write_resp(
                conn, 3007, 50, 0xfee00018, master_id=0x0020,
                attrs=RP_BUS_ATTR_EXT_BASE | RP_BUS_ATTR_PHYS_ADDR,
            )
            self.assertEqual(resp, RP_RESP_BUS_GENERIC_ERROR,
                             "memory-slave DMA with PHYS_ADDR must be rejected by VT-d IR")
            peer_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "intel-iommu,id=iommu0,intremap=on",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,"
                           "rp-chan0=50,mr=/machine/peripheral/iommu0/vtd-ir[0]",
            ],
            qtest, peer,
        )

    def test_icount_peer_sync_waits_for_vmclk_and_returns_real_clk(self):
        """Under -icount, future peer RP_CMD_SYNC waits for vmclk and returns real clk."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-icount-sync-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-icount-sync-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        def qmp_call(qmp, payload):
            qmp.sendall(payload)
            return qmp.recv(4096).decode("utf-8", errors="replace")

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=4", "-S",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # While paused (-S, vmclk == 0), send future sync (5 ms > 1 ms quantum)
            target_ts = 5_000_000
            conn.sendall(_pack_sync(2001, 0, 0, target_ts))

            # QEMU must NOT reply before virtual clock reaches target_ts
            conn.settimeout(0.3)
            with self.assertRaises(socket.timeout):
                _recv_pkt(conn)

            # Connect QMP and resume VM so virtual clock advances
            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp_call(qmp, b'{"execute":"qmp_capabilities"}\n')
            qmp_call(qmp, b'{"execute":"cont"}\n')

            conn.settimeout(5.0)
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 2001))
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            rsp_ts = struct.unpack(">Q", rsp[5][:8])[0]
            self.assertGreaterEqual(rsp_ts, target_ts)

            # Past timestamp sync must reply promptly with real vmclk, not echoed 0
            conn.sendall(_pack_sync(2002, 0, 0, 0))
            rsp2 = _recv_pkt(conn)
            self.assertIsNotNone(rsp2)
            self.assertEqual((rsp2[0], rsp2[2]), (RP_CMD_SYNC, 2002))
            self.assertTrue(rsp2[3] & RP_PKT_FLAGS_RESPONSE)
            rsp2_ts = struct.unpack(">Q", rsp2[5][:8])[0]
            self.assertGreaterEqual(rsp2_ts, target_ts)

            # Pause, enqueue a pending sync timer, then unrealize cleanly
            qmp_call(qmp, b'{"execute":"stop"}\n')
            conn.sendall(_pack_sync(2003, 0, 0, rsp2_ts + 100_000_000_000))
            time.sleep(0.1)
            qmp_call(qmp, b'{"execute":"device_del","arguments":{"id":"rp0"}}\n')
            qmp_call(qmp, b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            for s in (qmp, conn):
                if s is not None:
                    s.close()
            srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_remote_config_emulated_mask_and_cap_chaining(self):
        """remote-config overlays emulated PCI bits, chains caps, and forwards ext cfg."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(4096)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)  # VID/DID
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)      # Status: CAP_LIST
        struct.pack_into("<I", cfg_space, 0x10, 0x00000004)  # Broken RO BAR0
        cfg_space[0x34] = 0xc0                               # Remote cap head
        # Remote Vendor-Specific Cap at 0xc0
        cfg_space[0xc0] = 0x09  # Cap ID: Vendor-Specific
        cfg_space[0xc1] = 0x00  # Next: end
        struct.pack_into("<I", cfg_space, 0xc4, 0x12345678)
        # Remote PCIe Extended Config Space register at 0x100
        struct.pack_into("<I", cfg_space, 0x100, 0xdeadbeef)

        saw_cmd_write = []

        def qtest(qt):
            # Program pcie-root-port (00:02.0) secondary/subordinate bus = 1
            qt.pci_cfg_writel(0, 2, 0, 0x18, 0x00010100)
            # Enable Q35 PCIEXBAR (ECAM) at 0xb0000000 (256MB)
            qt.pci_cfg_writel(0, 0, 0, 0x60, 0xb0000001)

            # 1. Remote VID/DID comes from peer
            self.assertEqual(qt.pci_cfg_readl(1, 0, 0, 0x00), 0xbeefcafe)

            # 2. BAR0 probe returns QEMU's 16 KiB size mask, not peer's 0x00000004
            qt.pci_cfg_writel(1, 0, 0, 0x10, 0xffffffff)
            self.assertEqual(qt.pci_cfg_readl(1, 0, 0, 0x10), 0xffffc000)

            # 3. PCI_COMMAND is locally authoritative and write-snooped to peer
            qt.pci_cfg_writew(1, 0, 0, 0x04, 0x0006)  # MSE | BME
            self.assertEqual(qt.pci_cfg_readw(1, 0, 0, 0x04) & 0x0006, 0x0006)

            # 4. Interrupt Pin/Line are emulated locally
            self.assertEqual(qt.pci_cfg_readb(1, 0, 0, 0x3d), 1)
            qt.pci_cfg_writeb(1, 0, 0, 0x3c, 0x0a)
            self.assertEqual(qt.pci_cfg_readb(1, 0, 0, 0x3c), 0x0a)

            # 5. Capability chain includes local MSI-X, MSI, PCIe AND remote 0x09
            self.assertIsNotNone(qt.pci_find_cap(1, 0, 0, PCI_CAP_ID_MSIX))
            self.assertIsNotNone(qt.pci_find_cap(1, 0, 0, PCI_CAP_ID_MSI))
            self.assertIsNotNone(qt.pci_find_cap(1, 0, 0, PCI_CAP_ID_EXP))
            vendor_cap = qt.pci_find_cap(1, 0, 0, 0x09)
            self.assertEqual(vendor_cap, 0xc0)
            self.assertEqual(qt.pci_cfg_readl(1, 0, 0, 0xc4), 0x12345678)

            # 6. PCIe Extended Config Space (0x100) via ECAM forwards R/W to peer
            ecam_100 = 0xb0000000 + (1 << 20) + 0x100
            self.assertEqual(qt.readl(ecam_100), 0xdeadbeef)
            qt.writel(ecam_100, 0xcafebabe)
            self.assertEqual(qt.readl(ecam_100), 0xcafebabe)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                self.assertEqual(dev, RP_PCI_DEV_CONFIG)
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    if addr <= 0x05 and addr + alen > 0x04:
                        saw_cmd_write.append(
                            int.from_bytes(cfg_space[0x04:0x06], "little")
                        )
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "pcie-root-port,id=rp_port,addr=0x2",
                "-device", "remote-port-pci-device,bus=rp_port,addr=0x0,"
                           "rp-adaptor0=rp0,bar-size0=0x4000,"
                           "msi-vectors=2,msix-vectors=4,irq-pin=1,"
                           "remote-config=on",
            ],
            qtest, peer,
        )
        self.assertTrue(any((v & 0x0006) == 0x0006 for v in saw_cmd_write),
                        f"Expected snooped PCI_COMMAND write, got {saw_cmd_write}")

    def test_pci_reset_propagates_to_peer(self):
        """system_reset and PCIe secondary bus reset must pulse RP_PCI_DEV_MSG line 0."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-rst-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-rst-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-rst-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        def qmp_call(qmp, payload):
            qmp.sendall(payload)
            return qmp.recv(4096).decode("utf-8", errors="replace")

        def recv_reset_pulse(conn):
            vals = []
            for _ in range(2):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt, "Expected reset wire packet on RP_PCI_DEV_MSG")
                cmd, _, _, flags, dev, body = pkt
                self.assertEqual((cmd, dev), (RP_CMD_INTERRUPT, RP_PCI_DEV_MSG))
                self.assertTrue(flags & RP_PKT_FLAGS_POSTED)
                _, _, line, val = struct.unpack(">QQIB", body[:21])
                self.assertEqual(line, 0)
                vals.append(val)
            return vals

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "pcie-root-port,id=rp_port,addr=0x2",
            "-device", "remote-port-pci-device,bus=rp_port,addr=0x0,"
                       "rp-adaptor0=rp0",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qt_conn = qmp = qt = None
        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            conn, _ = rp_srv.accept()
            conn.settimeout(2)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)
            qt = _QTestClient(qt_conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp_call(qmp, b'{"execute":"qmp_capabilities"}\n')

            # 1. QMP system_reset must pulse reset wire high then low
            qmp_call(qmp, b'{"execute":"system_reset"}\n')
            self.assertEqual(recv_reset_pulse(conn), [1, 0])

            # 2. PCIe Secondary Bus Reset (Bridge Control 0x3e bit 6)
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)
            self.assertEqual(recv_reset_pulse(conn), [1, 0])

            qmp_call(qmp, b'{"execute":"quit"}\n')
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            if qt is not None:
                qt._f.close()
            for s in (qmp, qt_conn, conn):
                if s is not None:
                    s.close()
            rp_srv.close()
            qt_srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qt_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_graceful_shutdown_cleans_resources(self):
        """Peer EOF must gracefully shut down QEMU with exit code 1 and unlink sockets."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-disc-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-disc-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            self.assertTrue(os.path.exists(qmp_sock))

            # Peer closes connection (EOF)
            conn.close()
            conn = None

            proc.wait(timeout=4)
            _, err = proc.communicate(timeout=2)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Disconnected", err)
            self.assertFalse(os.path.exists(qmp_sock),
                             "QEMU exited without cleaning up QMP socket")
        finally:
            if conn is not None:
                conn.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            srv.close()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_exit_off_unblocks_inflight_mmio(self):
        """With exit-on-disconnect=off, peer EOF unblocks in-flight MMIO and keeps QEMU alive."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-exitoff-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-exitoff-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        errors = []
        hello_done = threading.Event()
        mmio_done = threading.Event()

        def peer_thread():
            conn = None
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)
                hello_done.set()

                # Receive in-flight MMIO read request and drop connection
                req = _recv_pkt(conn)
                self.assertIsNotNone(req)
                self.assertEqual(req[0], RP_CMD_READ)
                conn.close()
                conn = None
            except Exception as exc:
                errors.append(("peer", exc))
                hello_done.set()
            finally:
                if conn is not None:
                    conn.close()
                rp_srv.close()

        def qtest_thread():
            conn = qt = None
            try:
                qt_srv.settimeout(5)
                conn, _ = qt_srv.accept()
                conn.settimeout(4)
                self.assertTrue(hello_done.wait(timeout=4))
                qt = _QTestClient(conn)
                # Must unblock promptly when peer closes socket
                qt.readl(0xf0000000)
                # QEMU must remain alive and responsive
                qt.cmd("clock_step 100")
            except Exception as exc:
                errors.append(("qtest", exc))
            finally:
                mmio_done.set()
                if qt is not None:
                    qt._f.close()
                if conn is not None:
                    conn.close()
                qt_srv.close()

        t_peer = threading.Thread(target=peer_thread)
        t_qt = threading.Thread(target=qtest_thread)
        t_peer.start()
        t_qt.start()

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "exit-on-disconnect=off",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        try:
            self.assertTrue(mmio_done.wait(timeout=6))
            t_peer.join(timeout=4)
            t_qt.join(timeout=4)
            alive = proc.poll() is None
            if alive:
                proc.terminate()
                proc.wait(timeout=3)
            self.assertEqual(errors, [])
            self.assertTrue(alive,
                            f"QEMU exited early with code {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_non_socket_chardev_rejected(self):
        """remote-port must reject chardevs without chr_sync_read/chr_shutdown."""
        self.require_device("remote-port")
        res = subprocess.run([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", "null,id=rpc",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(
            "Remote-port requires a chardev supporting synchronous read and shutdown",
            res.stderr,
        )

    def test_icount_peer_sync_during_mmio_wait_no_deadlock(self):
        """Under -icount, peer future RP_CMD_SYNC during an in-flight MMIO wait must not deadlock."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        rp_sock = self._sock_path(f"rp-icount-dl-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-icount-dl-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=4", "-S",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qmp = None
        qmp_resp = []
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            def do_mmio_read():
                qmp.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1xw 0xf0000000"}}\n'
                )
                qmp_resp.append(qmp.recv(4096).decode("utf-8", errors="replace"))

            t = threading.Thread(target=do_mmio_read)
            t.start()

            # Peer receives the in-flight MMIO READ while QEMU holds BQL in rp_dev_wait_slot().
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
            ts, _attrs, addr, _alen, *_ = _unpack_busaccess_ext(pkt[5])

            # Peer sends a future RP_CMD_SYNC before answering the READ.
            # Because virtual clock is frozen while QEMU waits under BQL,
            # QEMU must reply immediately rather than deferring to a virtual timer.
            conn.sendall(_pack_sync(3001, 0, 0, 5_000_000))
            conn.settimeout(2.0)
            sync_rsp = _recv_pkt(conn)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual((sync_rsp[0], sync_rsp[2]), (RP_CMD_SYNC, 3001))
            self.assertTrue(sync_rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # Now answer the READ so QEMU's MMIO access completes.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, 4, data=struct.pack("<I", 0x12345678), ts=ts,
            ))
            t.join(timeout=4)
            self.assertFalse(t.is_alive())
            self.assertTrue(qmp_resp)
            self.assertIn("12345678", qmp_resp[0])
        finally:
            for s in (conn, qmp, srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_config_write_enables_bus_master_before_forward(self):
        """Local PCI config state (e.g. Bus Master) must update before forwarding write."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        done = threading.Event()
        dma_addr = 0x100000

        def qtest(qt):
            qt.writel(dma_addr, 0xdeadbeef)
            # Enable PCI_COMMAND_MASTER (bit 2)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            done.set()

        def peer(conn):
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]),
                             (RP_CMD_WRITE, RP_PCI_DEV_CONFIG))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            self.assertEqual(addr, 0x04)

            # Issue an immediate DMA read while QEMU is still waiting for the
            # config write response. Bus Master must already be enabled locally.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 777, 0, RP_PCI_DEV_DMA, dma_addr, 4,
            ))
            dma_rsp = _recv_pkt(conn)
            self.assertIsNotNone(dma_rsp)
            self.assertEqual((dma_rsp[0], dma_rsp[2], dma_rsp[4]),
                             (RP_CMD_READ, 777, RP_PCI_DEV_DMA))
            _, dma_attrs, _, _, _, _, dma_data, _ = _unpack_busaccess_ext(
                dma_rsp[5]
            )
            resp_code = (dma_attrs >> 8) & 0xf
            self.assertEqual(resp_code, RP_RESP_OK)
            self.assertEqual(struct.unpack("<I", dma_data)[0], 0xdeadbeef)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "snoop-config=on",
            ],
            qtest, peer,
        )

    def test_pci_remote_config_cap_chain_skips_mid_chain_collision(self):
        """remote-config cap chaining must skip colliding remote caps anywhere in the chain."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)  # PCI_STATUS_CAP_LIST

        # Remote chain: 0xc0 (Vendor 0x09) -> 0x7c (collides with local MSI cap) -> 0xd0 (PM 0x01) -> 0
        cfg_space[0x34] = 0xc0
        cfg_space[0xc0] = 0x09
        cfg_space[0xc1] = 0x7c
        cfg_space[0x7c] = 0x05  # remote MSI colliding with QEMU's local cap at 0x7c
        cfg_space[0x7d] = 0xd0
        cfg_space[0xd0] = 0x01  # PM cap
        cfg_space[0xd1] = 0x00

        def qtest(qt):
            # Confirm QEMU actually placed a local cap at 0x40 (MSI)
            local_msi = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            self.assertEqual(local_msi, 0x7c)

            # Walk the entire capability chain and ensure no loops and both remote caps appear
            visited = []
            ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
            while ptr != 0:
                self.assertNotIn(ptr, visited, f"Capability loop detected at 0x{ptr:x}: {visited}")
                visited.append(ptr)
                ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc

            self.assertIn(0xc0, visited)
            self.assertIn(0xd0, visited)
            self.assertEqual(qt.pci_find_cap(0, 4, 0, 0x01), 0xd0)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )

    def test_pci_intx_out_of_range_line_ignored(self):
        """Out-of-range INTx lines must not bypass irq_levels or clobber active INTx."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        ready = threading.Event()
        checked_first = threading.Event()
        deasserted = threading.Event()

        def qtest(qt):
            self.assertTrue(ready.wait(timeout=4))
            # Line 0 asserted -> PCI_STATUS_INTERRUPT (bit 3) must be set
            self.assertTrue(qt.pci_cfg_readw(0, 4, 0, 0x06) & 0x0008)
            checked_first.set()
            self.assertTrue(deasserted.wait(timeout=4))
            # Out-of-range line 2048 deassert must NOT clobber active line 0
            self.assertTrue(qt.pci_cfg_readw(0, 4, 0, 0x06) & 0x0008)
            done.set()

        def recv_irq_rsp(conn, expected_id):
            while True:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                if pkt[0] == RP_CMD_INTERRUPT and pkt[4] == RP_PCI_DEV_MSG:
                    continue
                self.assertEqual((pkt[0], pkt[2]), (RP_CMD_INTERRUPT, expected_id))
                return pkt

        def peer(conn):
            # Assert valid line 0 (non-posted so we know QEMU processed it)
            conn.sendall(_pack_interrupt(801, 0, RP_PCI_DEV_IRQ, 0, 1))
            recv_irq_rsp(conn, 801)
            ready.set()
            self.assertTrue(checked_first.wait(timeout=4))

            # Send out-of-range line 2048 with val=0
            conn.sendall(_pack_interrupt(802, 0, RP_PCI_DEV_IRQ, 2048, 0))
            recv_irq_rsp(conn, 802)
            deasserted.set()
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "irq-pin=1",
            ],
            qtest, peer,
        )

    def test_memory_slave_stream_width_coalesces_beats(self):
        """Streaming DMA (stream_width < len) must coalesce contiguous bytes per beat."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        payload = struct.pack("<II", 0x11223344, 0x55667788)

        def qtest(qt):
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            # Issue an 8-byte streaming write with stream_width=4 to MMIO 0xf0000000.
            # It should reach the memory-master on chan 0 as two 4-byte beats.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 901, 0, 1, 0xf0000000, 8,
                stream_width=4, data=payload,
            ))

            observed = []
            while True:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                if pkt[0] == RP_CMD_WRITE and pkt[4] == 0:
                    ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(pkt[5])
                    observed.append((addr, alen, data))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                        addr, alen, ts=ts,
                    ))
                elif pkt[0] == RP_CMD_WRITE and pkt[4] == 1 and (pkt[3] & RP_PKT_FLAGS_RESPONSE):
                    self.assertEqual(pkt[2], 901)
                    break

            self.assertEqual(observed, [
                (0, 4, struct.pack("<I", 0x11223344)),
                (0, 4, struct.pack("<I", 0x55667788)),
            ])
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,"
                           "rp-chan0=1",
            ],
            qtest, peer,
        )

    def test_icount_pending_peer_sync_flushed_on_mmio_wait(self):
        """Under -icount, queued future RP_CMD_SYNC must flush when QEMU enters MMIO wait."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        rp_sock = self._sock_path(f"rp-icount-flush-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-icount-flush-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=4", "-S",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qmp = None
        qmp_resp = []
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            # Peer sends a future RP_CMD_SYNC while wait_depth == 0 so it is queued
            # onto pending_peer_syncs with a QEMU_CLOCK_VIRTUAL timer.
            conn.sendall(_pack_sync(4001, 0, 0, 5_000_000))
            time.sleep(0.15)

            def do_mmio_read():
                qmp.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1xw 0xf0000000"}}\n'
                )
                qmp_resp.append(qmp.recv(4096).decode("utf-8", errors="replace"))

            t = threading.Thread(target=do_mmio_read)
            t.start()

            # Entering rp_dev_timed_wait_slot() must flush the queued RP_CMD_SYNC
            # response so a synchronous peer waiting on sync does not deadlock.
            conn.settimeout(2.0)
            read_pkt = None
            sync_rsp = None
            for _ in range(2):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                if pkt[0] == RP_CMD_READ and pkt[4] == 0:
                    read_pkt = pkt
                elif pkt[0] == RP_CMD_SYNC and (pkt[3] & RP_PKT_FLAGS_RESPONSE):
                    sync_rsp = pkt

            self.assertIsNotNone(read_pkt)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual(sync_rsp[2], 4001)

            ts, _attrs, addr, _alen, *_ = _unpack_busaccess_ext(read_pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, read_pkt[2], RP_PKT_FLAGS_RESPONSE, read_pkt[4],
                addr, 4, data=struct.pack("<I", 0xdeadbeef), ts=ts,
            ))
            t.join(timeout=4)
            self.assertFalse(t.is_alive())
            self.assertTrue(qmp_resp)
            self.assertIn("deadbeef", qmp_resp[0])
        finally:
            for s in (conn, qmp, srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_exit_off_stops_sync_timer(self):
        """With exit-on-disconnect=off and sync=on, peer disconnect must stop sync timer."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-stop-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-sync-stop-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,exit-on-disconnect=off,sync-quantum=100000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rp_conn = qt_conn = qt = None
        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            qt_conn, _ = qt_srv.accept()
            rp_conn.settimeout(4)
            qt_conn.settimeout(4)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn)

            # Drop peer connection and allow rp_disconnect_bh to run.
            rp_conn.close()
            rp_conn = None
            time.sleep(0.15)

            qt = _QTestClient(qt_conn)
            # Step to the next virtual timer deadline twice; sync timer must not
            # keep re-arming at 100000 ns intervals.
            deadlines = [int(qt.cmd("clock_step").split()[1]) for _ in range(3)]
            deltas = [deadlines[i + 1] - deadlines[i] for i in range(len(deadlines) - 1)]
            self.assertNotEqual(
                deadlines, [100000, 200000, 300000],
                f"sync_timer_hit kept firing after disconnect: {deadlines}",
            )
            self.assertFalse(
                all(d == 100000 for d in deltas),
                f"sync_timer_hit kept re-arming at sync-quantum: {deadlines}",
            )
        finally:
            if qt is not None:
                qt._f.close()
            for s in (rp_conn, qt_conn, rp_srv, qt_srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_out_of_range_dev_error_resp_handed_off_to_rp_process(self):
        """Out-of-range dev error responses must be handed off to rp_process in FIFO order."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        rx_order = []

        def qtest(qt):
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            conn.settimeout(4.0)
            # Send a DMA write on chan 1 to guest RAM (queued in rx_queue)
            # immediately followed by an out-of-range dev=2000 read.
            pkt_dma = _pack_busaccess_ext(
                RP_CMD_WRITE, 2000, 0, 1, 0x1000, 4,
                data=struct.pack("<I", 0x11223344),
            )
            pkt_oob = _pack_busaccess_ext(
                RP_CMD_READ, 2001, 0, 2000, 0x1000, 4,
            )
            conn.sendall(pkt_dma + pkt_oob)

            # While chan 0 forwarded write is in flight, rp_protocol_thread must NOT
            # bypass rx_queue and emit the dev=2000 error response ahead of pkt_dma.
            while len(rx_order) < 2:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pkt_id, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and dev == 0 and not (flags & RP_PKT_FLAGS_RESPONSE):
                    ts, _, addr, alen, *_ = _unpack_busaccess_ext(body)
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))
                elif flags & RP_PKT_FLAGS_RESPONSE:
                    rx_order.append((dev, pkt_id))

            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                           "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                           "map-size=0x1000,relative=true",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,"
                           "rp-chan0=1",
            ],
            qtest, peer,
        )
        self.assertEqual(
            rx_order, [(1, 2000), (2000, 2001)],
            f"Out-of-range dev error response bypassed rx_queue: {rx_order}",
        )


    def test_gpio_input_after_unrealize_does_not_abort(self):
        """Driving an input GPIO after remote-port-gpio unrealize must not abort QEMU."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        rp_sock = self._sock_path(f"rp-gpio-unr-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-gpio-unr-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-gpio-unr-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        def qmp_call(qmp, obj):
            qmp.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while True:
                chunk = qmp.recv(4096)
                self.assertTrue(chunk, "QMP closed unexpectedly")
                buf += chunk
                for line in buf.splitlines():
                    res = json.loads(line.decode())
                    if "return" in res or "error" in res:
                        return res

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                       "rp-chan0=1,num-gpios=2,posted-updates=off",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        rp_conn = qt_conn = qmp = qt = None
        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            rp_conn.settimeout(4)
            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn)

            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)
            qt = _QTestClient(qt_conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            self.assertIn("return", qmp_call(qmp, {"execute": "qmp_capabilities"}))

            # Unrealize rpg0 via QOM (unregisters rp_dev=1 while QOM object remains)
            r = qmp_call(qmp, {
                "execute": "qom-set",
                "arguments": {
                    "path": "/machine/peripheral/rpg0",
                    "property": "realized",
                    "value": False,
                },
            })
            self.assertIn("return", r)

            # Driving the input GPIO after unrealize must be ignored, not abort in
            # rp_dev_alloc_slot() assert(qatomic_read(&s->devs[dev])).
            resp = qt.cmd("set_irq_in /machine/peripheral/rpg0 unnamed-gpio-in 0 1")
            self.assertEqual(resp, "OK")

            qmp_call(qmp, {"execute": "quit"})
            proc.wait(timeout=4)
            self.assertEqual(proc.returncode, 0)
        finally:
            if qt is not None:
                qt._f.close()
            for s in (rp_conn, qt_conn, qmp, rp_srv, qt_srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stderr is not None:
                proc.stderr.close()
            for p in (rp_sock, qt_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_deferred_connect_wait_off_handshakes_on_open(self):
        """With server=on,wait=off, defer HELLO and thread start until CHR_EVENT_OPENED."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-wait-off-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-wait-off-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=on",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rp_conn = qt_conn = None
        try:
            qt_srv.settimeout(5)
            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)

            # Wait past initial machine reset; QEMU must still be alive waiting
            for _ in range(50):
                if os.path.exists(rp_sock):
                    break
                time.sleep(0.05)
            time.sleep(0.15)
            self.assertIsNone(
                proc.poll(),
                "QEMU exited during reset with server=on,wait=off before peer connected",
            )

            # Connect peer late: QEMU must send HELLO on CHR_EVENT_OPENED and answer SYNC
            rp_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            rp_conn.settimeout(4)
            rp_conn.connect(rp_sock)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello, "Expected HELLO after late peer connect")
            self.assertEqual(hello[0], RP_CMD_HELLO)

            _send_hello(rp_conn, pkt_id=100)
            rp_conn.sendall(_pack_sync(101, 0, 0, 0))
            sync_rsp = _recv_pkt(rp_conn)
            self.assertIsNotNone(sync_rsp, "Expected SYNC response after deferred handshake")
            self.assertEqual(sync_rsp[0], RP_CMD_SYNC)
            self.assertEqual(sync_rsp[2], 101)
            self.assertTrue(sync_rsp[3] & RP_PKT_FLAGS_RESPONSE)
        finally:
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            qt_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_deferred_connect_wait_off_resets_clk_base(self):
        """Delayed initial connect must anchor clk_base to session start."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-wait-off-clk-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-wait-off-clk-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=on",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rp_conn = qt_conn = None
        try:
            qt_srv.settimeout(5)
            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)
            qt_f = qt_conn.makefile("rwb", buffering=0)

            for _ in range(50):
                if os.path.exists(rp_sock):
                    break
                time.sleep(0.05)

            # Advance virtual clock significantly before peer connects.
            qt_f.write(b"clock_step 500000000\n")
            resp = qt_f.readline().decode().strip()
            self.assertTrue(resp.startswith("OK"), f"clock_step failed: {resp}")

            rp_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            rp_conn.settimeout(4)
            rp_conn.connect(rp_sock)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)

            _send_hello(rp_conn, pkt_id=100)
            rp_conn.sendall(_pack_sync(101, 0, 0, 0))
            sync_rsp = _recv_pkt(rp_conn)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual(sync_rsp[0], RP_CMD_SYNC)
            self.assertEqual(sync_rsp[2], 101)
            self.assertTrue(sync_rsp[3] & RP_PKT_FLAGS_RESPONSE)
            ts = struct.unpack(">Q", sync_rsp[5][:8])[0]
            self.assertEqual(
                ts, 0,
                f"Expected normalized timestamp 0 on delayed initial connect, got {ts}",
            )
        finally:
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            qt_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_before_hello_skips_thread_and_timer(self):
        """If peer disconnects before hello finishes, skip sync timer and shut down cleanly."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-early-disc-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-early-disc-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,exit-on-disconnect=off,sync-quantum=100000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rp_conn = qt_conn = qt = None
        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            # Drop immediately before hello handshake completes.
            rp_conn.close()
            rp_conn = None
            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(4)

            time.sleep(0.1)
            qt = _QTestClient(qt_conn)
            deadlines = [int(qt.cmd("clock_step").split()[1]) for _ in range(3)]
            self.assertNotEqual(
                deadlines, [100000, 200000, 300000],
                f"sync timer fired after early hello disconnect: {deadlines}",
            )
        finally:
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            rp_srv.close()
            qt_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_sync_oversized_response_shrinks_without_uaf(self):
        """Oversized sync responses must shrink s->rspqueue in place without UAF/heap corruption."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-big-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-sync-big-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock):
            if os.path.exists(path):
                os.unlink(path)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=100000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        rp_conn = qt_conn = None
        peer_err = []
        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            qt_conn, _ = qt_srv.accept()
            rp_conn.settimeout(5)
            qt_conn.settimeout(5)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn)

            # Ensure QEMU has processed HELLO before stepping virtual clock.
            rp_conn.sendall(_pack_sync(100, 0, 0, 0))
            sync0 = _recv_pkt(rp_conn)
            self.assertIsNotNone(sync0)
            self.assertEqual(sync0[0], RP_CMD_SYNC)

            pad = b"\x5a" * (2 * 1024 * 1024)

            def peer_loop():
                try:
                    for _ in range(3):
                        pkt = _recv_pkt(rp_conn)
                        if pkt is None:
                            peer_err.append("EOF waiting for RP_CMD_SYNC")
                            return
                        cmd, _, pkt_id, _, dev, body = pkt
                        if cmd != RP_CMD_SYNC:
                            peer_err.append(f"Unexpected cmd {cmd}")
                            return
                        ts = struct.unpack(">Q", body[:8])[0]
                        big_body = struct.pack(">Q", ts) + pad
                        hdr = struct.pack(
                            ">IIIII",
                            RP_CMD_SYNC, len(big_body), pkt_id,
                            RP_PKT_FLAGS_RESPONSE, dev,
                        )
                        rp_conn.sendall(hdr + big_body)
                except Exception as exc:
                    peer_err.append(repr(exc))

            t = threading.Thread(target=peer_loop, daemon=True)
            t.start()

            qt = _QTestClient(qt_conn)
            for _ in range(3):
                res = qt.cmd("clock_step 100000")
                self.assertTrue(res.startswith("OK"), f"clock_step failed: {res}")
            t.join(timeout=5)
            self.assertFalse(t.is_alive(), "peer thread did not finish")
            self.assertEqual(peer_err, [], f"peer errors: {peer_err}")
            self.assertIsNone(proc.poll(), f"QEMU exited with code {proc.returncode}")
            proc.terminate()
            rc = proc.wait(timeout=5)
            stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
            self.assertEqual(rc, 0, f"QEMU crashed on teardown rc={rc}: {stderr_out}")
        finally:
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            rp_srv.close()
            qt_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stderr:
                proc.stderr.close()
            for path in (rp_sock, qt_sock):
                if os.path.exists(path):
                    os.unlink(path)

    def test_pci_reset_wire_nonzero_hold_duration(self):
        """PCI reset wire deassert timestamp must advance past assert by reset-hold-ns."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        ready = threading.Event()
        done = threading.Event()
        pulses = []

        def qtest(qt):
            self.assertTrue(ready.wait(timeout=4))
            # Trigger PCIe Secondary Bus Reset on root port 00:02.0
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            conn.settimeout(4)
            # Round-trip a sync packet so QEMU has definitely processed HELLO
            # before qtest triggers Secondary Bus Reset.
            conn.sendall(_pack_sync(100, 0, 0, 0))
            sync_rsp = _recv_pkt(conn)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual(sync_rsp[0], RP_CMD_SYNC)
            ready.set()
            for _ in range(2):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, _, flags, dev, body = pkt
                self.assertEqual((cmd, dev), (RP_CMD_INTERRUPT, RP_PCI_DEV_MSG))
                self.assertTrue(flags & RP_PKT_FLAGS_POSTED)
                ts, _, line, val = struct.unpack(">QQIB", body[:21])
                self.assertEqual(line, 0)
                pulses.append((val, ts))
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "pcie-root-port,id=rp_port,addr=0x2",
                "-device", "remote-port-pci-device,bus=rp_port,addr=0x0,"
                           "rp-adaptor0=rp0",
            ],
            qtest, peer,
        )
        self.assertEqual([v for v, _ in pulses], [1, 0])
        self.assertGreaterEqual(
            pulses[1][1] - pulses[0][1], 100,
            f"Reset pulse had 0ns / too-short hold duration: {pulses}",
        )


    def test_pci_bar_unaligned_access_split(self):
        """Unaligned PCI BAR accesses must be split into naturally aligned RP transactions."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        mem = bytearray(64)
        observed = []

        def qtest(qt):
            qt.pci_cfg_writel(0, 4, 0, 0x10, 0xe0000000)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0002)
            qt.writel(0xe0000002, 0xdeadbeef)
            self.assertEqual(qt.readl(0xe0000002), 0xdeadbeef)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if dev != RP_PCI_DEV_BAR_BASE:
                    continue
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                observed.append((cmd, addr, alen))
                if cmd == RP_CMD_WRITE:
                    mem[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))
                elif cmd == RP_CMD_READ:
                    rdata = bytes(mem[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "nr-mm-bars=1,bar-size0=0x1000",
            ],
            qtest, peer,
        )
        self.assertTrue(observed)
        for cmd, addr, alen in observed:
            self.assertEqual(
                addr % alen, 0,
                f"Unaligned BAR transaction forwarded to peer: cmd={cmd} addr=0x{addr:x} len={alen}",
            )


    def test_migration_blocked_for_remote_port(self):
        """Live CoSim remote-port devices must block VM migration via VMState."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        rp_sock = self._sock_path(f"rp-mig-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-mig-{time.monotonic_ns()}.sock")
        mig_file = self._sock_path(f"mig-out-{time.monotonic_ns()}.bin")
        for p in (rp_sock, qmp_sock, mig_file):
            if os.path.exists(p):
                os.unlink(p)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qmp", f"unix:{qmp_sock},server,nowait",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=off",
            "-device", "remote-port-pci-device,id=rppci0,rp-adaptor0=rp0,rp-chan0=0",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rp_conn = qmp_conn = None
        try:
            rp_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            rp_conn.settimeout(4)
            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn)

            # Connect to QMP socket
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if os.path.exists(qmp_sock):
                    try:
                        qmp_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        qmp_conn.settimeout(4)
                        qmp_conn.connect(qmp_sock)
                        break
                    except OSError:
                        qmp_conn.close()
                        qmp_conn = None
                time.sleep(0.05)
            self.assertIsNotNone(qmp_conn, "Failed to connect to QMP")

            qmp_f = qmp_conn.makefile("rw", encoding="utf-8", newline="\n")
            _ = json.loads(qmp_f.readline())  # greeting
            qmp_f.write(json.dumps({"execute": "qmp_capabilities"}) + "\n")
            qmp_f.flush()
            cap_resp = json.loads(qmp_f.readline())
            self.assertIn("return", cap_resp)

            qmp_f.write(json.dumps({
                "execute": "migrate",
                "arguments": {"uri": f"file:{mig_file}"},
            }) + "\n")
            qmp_f.flush()
            mig_resp = None
            for _ in range(10):
                msg = json.loads(qmp_f.readline())
                if "return" in msg or "error" in msg:
                    mig_resp = msg
                    break
            self.assertIsNotNone(mig_resp)
            self.assertIn(
                "error", mig_resp,
                f"Expected migrate to be blocked as unmigratable, got: {mig_resp}",
            )
            desc = mig_resp["error"].get("desc", "").lower()
            self.assertIn(
                "non-migratable", desc,
                f"Unexpected migrate error message: {mig_resp}",
            )
        finally:
            if qmp_conn is not None:
                qmp_conn.close()
            if rp_conn is not None:
                rp_conn.close()
            rp_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            for p in (rp_sock, qmp_sock, mig_file):
                if os.path.exists(p):
                    os.unlink(p)


    def test_pci_remote_config_cap_chain_cached_no_redundant_rpcs(self):
        """Repeated reads of colliding config bytes must not re-walk remote cap chain."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)  # PCI_STATUS_CAP_LIST
        cfg_space[0x34] = 0xc0
        cfg_space[0xc0] = 0x09
        cfg_space[0xc1] = 0x7c
        cfg_space[0x7c] = 0x05
        cfg_space[0x7d] = 0xd0
        cfg_space[0xd0] = 0x01
        cfg_space[0xd1] = 0x00
        # Non-cap vendor register at 0xe0 whose byte at 0xe1 equals local MSI offset 0x7c.
        struct.pack_into("<I", cfg_space, 0xe0, 0x12347c56)
        rpc_reads = []

        def qtest(qt):
            for _ in range(5):
                self.assertEqual(qt.pci_cfg_readl(0, 4, 0, 0xe0), 0x12347c56)
            # Also verify cap traversal still skips 0x7c and reaches 0xd0.
            self.assertEqual(qt.pci_find_cap(0, 4, 0, 0x01), 0xd0)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rpc_reads.append((addr, alen))
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )

        # PCI_STATUS (0x06) and PCI_CAPABILITY_LIST (0x34) must be walked at most once.
        status_walks = [r for r in rpc_reads if r == (0x06, 2)]
        cap_head_walks = [r for r in rpc_reads if r == (0x34, 1)]
        self.assertEqual(len(status_walks), 1,
                         f"Expected single remote cap-chain walk, got {rpc_reads}")
        self.assertEqual(len(cap_head_walks), 1,
                         f"Expected single remote cap-chain walk, got {rpc_reads}")


    def test_pci_remote_config_cap_dedup_and_reset_invalidation(self):
        """remote-config must filter duplicate local cap IDs and invalidate cap cache on reset."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)  # PCI_STATUS_CAP_LIST
        # Remote chain: 0xb0 (duplicate MSI 0x05 at non-colliding offset) -> 0xc0 (Vendor 0x09) -> 0
        cfg_space[0x34] = 0xb0
        cfg_space[0xb0] = 0x05  # duplicate MSI
        cfg_space[0xb1] = 0xc0
        cfg_space[0xc0] = 0x09  # Vendor cap
        cfg_space[0xc1] = 0x00
        rpc_reads = []

        def walk_caps(qt):
            visited = []
            ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
            while ptr != 0:
                self.assertNotIn(ptr, visited)
                cap_id = qt.pci_cfg_readb(0, 4, 0, ptr)
                visited.append((ptr, cap_id))
                ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc
            return visited

        def qtest(qt):
            caps_before = walk_caps(qt)
            ptrs = [p for p, _ in caps_before]
            ids = [cid for _, cid in caps_before]
            # Duplicate remote MSI at 0xb0 must be filtered out; only local MSI remains.
            self.assertNotIn(0xb0, ptrs, f"Duplicate remote MSI cap at 0xb0 was not filtered: {caps_before}")
            self.assertEqual(ids.count(PCI_CAP_ID_MSI), 1, f"Expected single MSI cap: {caps_before}")
            self.assertIn(0xc0, ptrs)

            # Enabling MSI must NOT invalidate remote_cap_cached (no extra status/head walk).
            walks_before_msi = sum(1 for r in rpc_reads if r == (0x34, 1))
            local_msi = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            mctl = qt.pci_cfg_readw(0, 4, 0, local_msi + 2)
            qt.pci_cfg_writew(0, 4, 0, local_msi + 2, mctl | 0x0001)
            walk_caps(qt)
            walks_after_msi = sum(1 for r in rpc_reads if r == (0x34, 1))
            self.assertEqual(walks_after_msi, walks_before_msi,
                             "Enabling MSI unnecessarily invalidated remote_cap_cached")

            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if cmd == RP_CMD_INTERRUPT:
                    continue
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rpc_reads.append((addr, alen))
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )

    def test_pci_remote_config_cap_cache_invalidated_on_reset(self):
        """PCI reset must invalidate remote_cap_cached so updated remote caps are seen."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)
        cfg_space[0x34] = 0xc0
        cfg_space[0xc0] = 0x09  # Vendor cap
        cfg_space[0xc1] = 0x00

        def qtest(qt):
            # Program root port 00:02.0 bus numbers (primary=0, secondary=1, sub=1)
            qt.pci_cfg_writel(0, 2, 0, 0x18, 0x00010100)
            # Initial walk caches 0xc0 -> 0
            self.assertEqual(qt.pci_find_cap(1, 0, 0, 0x09), 0xc0)
            self.assertIsNone(qt.pci_find_cap(1, 0, 0, 0x01))

            # Mutate remote cap head (0x34) to point to PM cap at 0xd0
            cfg_space[0x34] = 0xd0
            cfg_space[0xd0] = 0x01
            cfg_space[0xd1] = 0x00

            # Trigger PCIe Secondary Bus Reset on root port 00:02.0
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)

            # After reset, cache must be invalidated and new PM cap at 0xd0 discovered
            self.assertEqual(qt.pci_find_cap(1, 0, 0, 0x01), 0xd0,
                             "Stale remote_cap_cached not invalidated after PCI reset")
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if cmd == RP_CMD_INTERRUPT:
                    continue
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "pcie-root-port,id=rp_port,addr=0x2",
                "-device", "remote-port-pci-device,bus=rp_port,addr=0x0,"
                           "rp-adaptor0=rp0,msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )


    def test_pci_remote_config_logs_dropped_colliding_cap(self):
        """Dropping a colliding remote PCI capability must log a LOG_UNIMP diagnostic."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        rp_sock = self._sock_path(f"rp-cap-log-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-cap-log-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults", "-d", "unimp",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                       "msi-vectors=2,remote-config=on",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        cfg_space = bytearray(256)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)
        cfg_space[0x34] = 0x40
        cfg_space[0x40] = 0x01  # PM cap colliding with local PCIe cap at 0x40
        cfg_space[0x41] = 0x00

        done = threading.Event()
        rp_conn = qt_conn = None
        peer_thread = None

        def peer_loop(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if cmd == RP_CMD_READ:
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=bytes(cfg_space[addr:addr + alen]),
                        ts=ts,
                    ))

        try:
            rp_srv.settimeout(5)
            qt_srv.settimeout(5)
            rp_conn, _ = rp_srv.accept()
            qt_conn, _ = qt_srv.accept()
            rp_conn.settimeout(4)
            qt_conn.settimeout(4)

            hello = _recv_pkt(rp_conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(rp_conn, pkt_id=1)

            peer_thread = threading.Thread(target=peer_loop, args=(rp_conn,),
                                           daemon=True)
            peer_thread.start()

            qt = _QTestClient(qt_conn)
            self.assertIsNone(qt.pci_find_cap(0, 4, 0, 0x01))
            done.set()
            peer_thread.join(timeout=2)
        finally:
            done.set()
            if peer_thread is not None:
                peer_thread.join(timeout=2)
            if rp_conn is not None:
                rp_conn.close()
            if qt_conn is not None:
                qt_conn.close()
            rp_srv.close()
            qt_srv.close()
            proc.terminate()
            try:
                _, stderr_text = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_text = proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

        self.assertIn(
            "Dropping remote PCI capability 0x01 at 0x40",
            stderr_text,
            f"Expected LOG_UNIMP warning for dropped cap, got: {stderr_text!r}",
        )

    def test_wait_hello_unconnected_no_deadlock(self):
        rp_sock = self._sock_path(f"rp-unconn-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-unconn-{time.monotonic_ns()}.sock")
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-machine", "q35",
                "-accel", "qtest",
                "-display", "none",
                "-qtest", f"unix:{qt_sock}",
                "-chardev", f"socket,id=rp0,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp,chrdev-id=rp0,exit-on-disconnect=false",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        qt_conn = None
        try:
            qt_srv.settimeout(5)
            qt_conn, _ = qt_srv.accept()
            qt_conn.settimeout(3)
            qt = _QTestClient(qt_conn)
            # Without a connected peer, readl must fail fast instead of
            # deadlocking in rp_wait_hello() while holding BQL.
            resp = qt.cmd("readl 0x10000000")
            self.assertTrue(resp.startswith("OK"), f"Unexpected qtest reply: {resp!r}")
        finally:
            if qt_conn is not None:
                qt_conn.close()
            qt_srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_reset_exit_monotonic_timestamps(self):
        """Outgoing RP timestamps must remain monotonic after reset-hold-ns."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        ready = threading.Event()
        done = threading.Event()
        events = []

        def qtest(qt):
            self.assertTrue(ready.wait(timeout=4))
            # Assign secondary bus 1 on root port 00:02.0
            qt.pci_cfg_writel(0, 2, 0, 0x18, 0x00010100)
            # Trigger Secondary Bus Reset assert + deassert
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)
            # Immediately issue a config read forwarded over remote-port
            val = qt.pci_cfg_readl(1, 0, 0, 0x00)
            self.assertEqual(val, 0x12345678)
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            conn.settimeout(4)
            conn.sendall(_pack_sync(200, 0, 0, 0))
            sync_rsp = _recv_pkt(conn)
            self.assertIsNotNone(sync_rsp)
            self.assertEqual(sync_rsp[0], RP_CMD_SYNC)
            ready.set()
            for _ in range(3):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pkt_id, flags, dev, body = pkt
                if cmd == RP_CMD_INTERRUPT:
                    ts, _, line, val = struct.unpack(">QQIB", body[:21])
                    events.append(("INT", line, val, ts))
                elif cmd == RP_CMD_READ:
                    ts = struct.unpack(">Q", body[:8])[0]
                    events.append(("READ", dev, 0, ts))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        0, 4, data=struct.pack("<I", 0x12345678), ts=ts,
                    ))
                else:
                    self.fail(f"Unexpected packet cmd={cmd}")
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "pcie-root-port,id=rp_port,addr=0x2",
                "-device", "remote-port-pci-device,bus=rp_port,addr=0x0,"
                           "rp-adaptor0=rp0,remote-config=true,reset-hold-ns=100",
            ],
            qtest, peer,
        )
        self.assertEqual(events[0][0], "INT")
        self.assertEqual(events[1][0], "INT")
        self.assertEqual(events[2][0], "READ")
        ts_assert, ts_deassert, ts_read = events[0][3], events[1][3], events[2][3]
        self.assertGreaterEqual(ts_deassert - ts_assert, 100, f"Short hold: {events}")
        self.assertGreaterEqual(
            ts_read, ts_deassert,
            f"Non-monotonic timestamp after reset exit: {events}",
        )

    def test_dma_combined_memtx_error_not_ok(self):
        """Combined MemTxResult bitmasks must never be reported as RP_RESP_OK."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-memtx-mask-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=1,"
                       "map-num=1,map-offset=0x10000000,map-size=0x1000",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # 8-byte DMA write spanning 0x10000ffc (MMIO master -> MEMTX_ERROR)
            # and 0x10001000 (unmapped -> MEMTX_DECODE_ERROR), producing
            # MEMTX_ERROR | MEMTX_DECODE_ERROR (3).
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 4101, 0, 0, 0x10000ffc, 8,
                attrs=RP_BUS_ATTR_EXT_BASE, data=b"\x55" * 8,
            ))
            req = _recv_pkt(conn)
            self.assertIsNotNone(req)
            self.assertEqual((req[0], req[4]), (RP_CMD_WRITE, 1))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(req[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, req[2], RP_PKT_FLAGS_RESPONSE, 1, addr, alen,
                attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_BUS_GENERIC_ERROR << 8),
                ts=ts,
            ))

            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_WRITE, 4101))
            _, rsp_attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            resp_code = (rsp_attrs >> 8) & 0xf
            self.assertEqual(resp_code, RP_RESP_BUS_GENERIC_ERROR,
                             f"Combined MemTxResult must not map to RP_RESP_OK: {resp_code}")
        finally:
            if conn is not None:
                conn.close()
            srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)

    def test_peer_sync_ordered_behind_queued_dma(self):
        """Peer SYNC sent after DMA must not overtake queued DMA in protocol thread."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = self._sock_path(f"rp-sync-order-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-slave,id=rps0,rp-adaptor0=rp0,rp-chan0=0",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # Send back-to-back DMA READ + SYNC in a single write across 20
            # iterations; DMA READ_RESP must always arrive before SYNC_RESP.
            for i in range(20):
                dma_id = 4200 + i * 2
                sync_id = dma_id + 1
                dma_pkt = _pack_busaccess_ext(
                    RP_CMD_READ, dma_id, 0, 0, 0x1000, 4,
                    attrs=RP_BUS_ATTR_EXT_BASE,
                )
                sync_pkt = _pack_sync(sync_id, 0, 0, 0)
                conn.sendall(dma_pkt + sync_pkt)

                r1 = _recv_pkt(conn)
                r2 = _recv_pkt(conn)
                self.assertIsNotNone(r1)
                self.assertIsNotNone(r2)
                self.assertEqual(
                    (r1[0], r1[2]), (RP_CMD_READ, dma_id),
                    f"Iteration {i}: SYNC overtook queued DMA (first={r1[0]} id={r1[2]})",
                )
                self.assertEqual((r2[0], r2[2]), (RP_CMD_SYNC, sync_id))
        finally:
            if conn is not None:
                conn.close()
            srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)

    def test_pci_remote_config_all_ones_no_bogus_cap(self):
        """All-ones remote PCI config space (0xff) must not register a bogus 0xff cap."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(b"\xff" * 256)

        def qtest(qt):
            # All-ones remote status/cap_ptr must not synthesize a bogus 0xff cap at 0xfc.
            self.assertIsNone(
                qt.pci_find_cap(0, 4, 0, 0xff),
                "All-ones remote PCI config space registered bogus 0xff capability",
            )
            # Local MSI and PCIe capabilities must still be discoverable and
            # the chain must terminate cleanly with no bogus 0xff capability.
            seen_ids = []
            ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
            while ptr != 0:
                cap_id = qt.pci_cfg_readb(0, 4, 0, ptr)
                seen_ids.append(cap_id)
                ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc
            self.assertIn(0x05, seen_ids)
            self.assertNotIn(0xff, seen_ids)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if cmd == RP_CMD_INTERRUPT:
                    continue
                ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )

    def test_icount_peer_sync_after_disconnect_no_stray_timer(self):
        """Queued future peer SYNC drained after disconnect must not arm stray timer."""
        self.require_device("remote-port")

        rp_sock = self._sock_path(f"rp-sync-disc-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-sync-disc-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qmp_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=0,sleep=off",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync-quantum=1000000,exit-on-disconnect=off",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        conn = None
        qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            # Send a future-timestamp SYNC (beyond sync-quantum so it goes to
            # rx_queue / rp_cmd_sync) and immediately close the peer socket.
            conn.sendall(_pack_sync(4301, 0, 0, 20_000_000))
            conn.close()
            conn = None

            deadline = time.time() + 5
            while time.time() < deadline and not os.path.exists(qmp_sock):
                time.sleep(0.02)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            # Let icount virtual clock advance past the queued sync target.
            time.sleep(0.2)
            self.assertIsNone(proc.poll(), "QEMU exited unexpectedly with exit-on-disconnect=off")

            qmp.sendall(b'{"execute":"quit"}\n')
            _, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0)
            self.assertNotIn(b"Failed to write", stderr)
        finally:
            if qmp is not None:
                qmp.close()
            if conn is not None:
                conn.close()
            srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)
            for path in (rp_sock, qmp_sock):
                if os.path.exists(path):
                    os.unlink(path)

    def test_sync_timer_preserves_min_clk_after_pci_reset(self):
        """sync_timer_hit() must not reset s->min_clk and cause backward timestamps."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-minclk-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-minclk-{time.monotonic_ns()}.sock")
        for path in (rp_sock, qt_sock):
            if os.path.exists(path):
                os.unlink(path)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=1000000",
            "-device", "pcie-root-port,id=rp_port,slot=0,addr=0x2",
            "-device", "remote-port-pci-device,bus=rp_port,rp-adaptor0=rp0,"
                       "reset-hold-ns=50000000",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        conn = None
        qt_conn = None
        timestamps = []
        errors = []
        done = threading.Event()
        two_syncs = threading.Event()

        def peer():
            sync_count = 0
            try:
                while not done.is_set():
                    conn.settimeout(0.2)
                    try:
                        pkt = _recv_pkt(conn)
                    except socket.timeout:
                        continue
                    if pkt is None:
                        break
                    cmd, _, pid, _, dev, body = pkt
                    if cmd == RP_CMD_INTERRUPT:
                        ts, _, _, val = struct.unpack(">QQIB", body)
                        timestamps.append(("IRQ", val, ts))
                    elif cmd == RP_CMD_SYNC:
                        (ts,) = struct.unpack(">Q", body)
                        timestamps.append(("SYNC", pid, ts))
                        conn.sendall(_pack_sync(pid, RP_PKT_FLAGS_RESPONSE,
                                                dev, ts))
                        sync_count += 1
                        if sync_count >= 2:
                            two_syncs.set()
            except Exception as exc:
                errors.append(exc)

        t_peer = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            t_peer = threading.Thread(target=peer)
            t_peer.start()

            deadline = time.time() + 5
            while time.time() < deadline and not os.path.exists(qt_sock):
                time.sleep(0.02)
            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Secondary Bus Reset advances s->min_clk by reset-hold-ns (50ms).
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)

            # Fire sync_timer_hit() twice while virtual clock (1ms, 2ms) is
            # still well below min_clk (50ms).
            qt.cmd("clock_step 1000000")
            qt.cmd("clock_step 1000000")
            self.assertTrue(two_syncs.wait(timeout=4),
                            f"Expected >=2 sync packets, got {timestamps}")
        finally:
            done.set()
            if qt_conn is not None:
                qt_conn.close()
            if t_peer is not None:
                t_peer.join(timeout=4)
            if conn is not None:
                conn.close()
            srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for path in (rp_sock, qt_sock):
                if os.path.exists(path):
                    os.unlink(path)

        self.assertEqual(errors, [])
        deasserts = [ts for kind, val, ts in timestamps
                     if kind == "IRQ" and val == 0]
        sync_ts = [ts for kind, _, ts in timestamps if kind == "SYNC"]
        self.assertEqual(len(deasserts), 1)
        self.assertGreaterEqual(len(sync_ts), 2)
        for ts in sync_ts:
            self.assertGreaterEqual(
                ts, deasserts[0],
                f"Timestamp regressed below min_clk after sync_timer_hit: {timestamps}",
            )

    def test_malformed_hello_does_not_hang_wait_hello(self):
        """A malformed RP_CMD_hello must disconnect instead of hanging rp_wait_hello()."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-badhello-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-badhello-{time.monotonic_ns()}.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-machine", "q35",
                "-accel", "qtest",
                "-display", "none",
                "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rp0,path={rp_sock}",
                "-device", "remote-port,id=rp,chrdev-id=rp0,exit-on-disconnect=false",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        conn = None
        qt_conn = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)

            # Send a malformed RP_CMD_hello with empty payload (len=0) and keep
            # the socket open.
            conn.sendall(struct.pack(">5I", RP_CMD_HELLO, 0, 1, 0, 0))

            deadline = time.time() + 5
            while time.time() < deadline and not os.path.exists(qt_sock):
                time.sleep(0.02)
            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(3)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Must not hang in rp_wait_hello() under BQL.
            resp = qt.cmd("readl 0x10000000")
            self.assertTrue(resp.startswith("OK"), f"Unexpected qtest reply: {resp!r}")
        finally:
            if qt_conn is not None:
                qt_conn.close()
            if conn is not None:
                conn.close()
            srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_bar_read_error_returns_all_ones(self):
        """Failed PCI BAR reads (ret != MEMTX_OK) must return all-ones (~0)."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        bar0_addr = 0xe0000000

        def qtest(qt):
            # Program BAR0 and enable Memory Space in PCI Command register
            qt.pci_cfg_writel(0, 4, 0, 0x10, bar0_addr)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0002)

            val32 = qt.readl(bar0_addr + 0x10)
            self.assertEqual(val32, 0xffffffff,
                             f"Expected 0xffffffff on BAR read error, got {val32:#x}")
            val16 = qt.readw(bar0_addr + 0x14)
            self.assertEqual(val16, 0xffff,
                             f"Expected 0xffff on 16-bit BAR read error, got {val16:#x}")
            val8 = qt.readb(bar0_addr + 0x16)
            self.assertEqual(val8, 0xff,
                             f"Expected 0xff on 8-bit BAR read error, got {val8:#x}")
            done.set()

        def peer(conn):
            for expected_off, expected_len in ((0x10, 4), (0x14, 2), (0x16, 1)):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual((pkt[0], pkt[4]),
                                 (RP_CMD_READ, RP_PCI_DEV_BAR_BASE))
                ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
                self.assertEqual((addr, alen), (expected_off, expected_len))
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                    addr, alen,
                    attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_ADDR_ERROR << 8),
                    data=b"\x00" * alen, ts=ts,
                ))

        self._run_with_qtest_and_peer(
            [
                "-device",
                "remote-port-pci-device,id=rppci,addr=0x4,rp-adaptor0=rp0,"
                "rp-chan0=0,nr-mm-bars=1,bar-size0=0x1000,"
                "use-rp-requester-id=on",
            ],
            qtest, peer,
        )
        self.assertTrue(done.is_set())

    def test_gpio_reset_deasserts_output_lines(self):
        """rp_gpio_reset() must deassert previously raised gpio_out lines."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        rp_sock = self._sock_path(f"rp-gpio-rst-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-gpio-rst-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-gpio-rst-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock}",
                "-device", "remote-port,id=rp0,chrdev-id=rpc",
                "-device", "remote-port-gpio,id=rpg0,rp-adaptor0=rp0,"
                           "rp-chan0=0,num-gpios=2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def qmp_call(s, obj):
            s.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while True:
                chunk = s.recv(4096)
                self.assertTrue(chunk, "QMP closed unexpectedly")
                buf += chunk
                for line in buf.splitlines():
                    d = json.loads(line.decode())
                    if "return" in d or "error" in d:
                        return d

        conn = qt_conn = qmp = None
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(qt_sock) and os.path.exists(qmp_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            self.assertIn("return", qmp_call(qmp, {"execute": "qmp_capabilities"}))

            qt.cmd("irq_intercept_out /machine/peripheral/rpg0")

            # Assert GPIO output line 0 from peer.
            conn.sendall(_pack_interrupt(3001, 0, 0, line=0, val=1))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            self.assertEqual((rsp[0], rsp[2]), (RP_CMD_INTERRUPT, 3001))

            # Trigger machine reset; gpio_out[0] must be lowered.
            self.assertIn("return", qmp_call(qmp, {"execute": "system_reset"}))

            qt._f.write(b"clock_step 1\n")
            irqs = []
            while True:
                line = qt._f.readline().decode().strip()
                if line.startswith("OK"):
                    break
                irqs.append(line)

            self.assertEqual(
                irqs, ["IRQ raise 0", "IRQ lower 0"],
                f"Expected IRQ lower 0 after system_reset, got {irqs}",
            )
        finally:
            for s in (qmp, qt_conn, conn):
                if s is not None:
                    s.close()
            srv.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_reconnect_after_disconnect_exit_off(self):
        """With exit-on-disconnect=false and server=on, a reconnecting peer must handshake and work."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-reconn-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-reconn-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = c2 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Session 1: connect, handshake, serve one MMIO read, then disconnect.
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(3)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)

            res1 = []
            def do_read1():
                res1.append(qt.readl(0x10000000))
            t1 = threading.Thread(target=do_read1)
            t1.start()
            pkt1 = _recv_pkt(c1)
            self.assertIsNotNone(pkt1)
            self.assertEqual(pkt1[0], RP_CMD_READ)
            ts1, _, addr1, alen1, _, _, _, _ = _unpack_busaccess_ext(pkt1[5])
            c1.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt1[2], RP_PKT_FLAGS_RESPONSE, pkt1[4],
                addr1, alen1, data=struct.pack("<I", 0x11111111), ts=ts1,
            ))
            t1.join(timeout=4)
            self.assertEqual(res1, [0x11111111])

            c1.close()
            c1 = None
            # Let QEMU process the disconnect event.
            time.sleep(0.1)

            # Session 2: reconnect on the same server=on socket.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(3)
            c2.connect(rp_sock)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2, "Reconnected peer did not receive RP_CMD_hello")
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)

            res2 = []
            def do_read2():
                res2.append(qt.readl(0x10000004))
            t2 = threading.Thread(target=do_read2)
            t2.start()
            pkt2 = _recv_pkt(c2)
            self.assertIsNotNone(pkt2)
            self.assertEqual(pkt2[0], RP_CMD_READ)
            ts2, _, addr2, alen2, _, _, _, _ = _unpack_busaccess_ext(pkt2[5])
            c2.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt2[2], RP_PKT_FLAGS_RESPONSE, pkt2[4],
                addr2, alen2, data=struct.pack("<I", 0x22222222), ts=ts2,
            ))
            t2.join(timeout=4)
            self.assertEqual(res2, [0x22222222])
        finally:
            for s in (c2, c1, qt_conn):
                if s is not None:
                    s.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_icount_peer_sync_cannot_overtake_pending_sync(self):
        """Under -icount, a within-quantum SYNC must not overtake an earlier pending SYNC."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        rp_sock = self._sock_path(f"rp-icount-order-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-icount-order-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qmp_sock):
            if os.path.exists(p):
                os.unlink(p)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=4", "-S",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xf0000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = qmp = None
        qmp_resp = []
        try:
            srv.settimeout(5)
            conn, _ = srv.accept()
            conn.settimeout(4)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            # SYNC #1: far in the future -> deferred onto pending_peer_syncs.
            conn.sendall(_pack_sync(5001, 0, 0, 5_000_000))
            time.sleep(0.15)

            # SYNC #2: within sync-quantum (100us < 1ms) -> must NOT overtake #1.
            conn.sendall(_pack_sync(5002, 0, 0, 100_000))

            conn.settimeout(0.3)
            overtook = None
            try:
                overtook = _recv_pkt(conn)
            except socket.timeout:
                pass
            self.assertIsNone(
                overtook,
                f"SYNC #2 overtook earlier pending SYNC #1: {overtook}",
            )

            # Trigger MMIO wait to flush pending_peer_syncs in FIFO order.
            def do_mmio_read():
                qmp.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1xw 0xf0000000"}}\n'
                )
                qmp_resp.append(qmp.recv(4096).decode("utf-8", errors="replace"))

            t = threading.Thread(target=do_mmio_read)
            t.start()

            conn.settimeout(2.0)
            sync_ids = []
            read_pkt = None
            for _ in range(3):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                if pkt[0] == RP_CMD_READ and pkt[4] == 0:
                    read_pkt = pkt
                elif pkt[0] == RP_CMD_SYNC and (pkt[3] & RP_PKT_FLAGS_RESPONSE):
                    sync_ids.append(pkt[2])

            self.assertEqual(sync_ids, [5001, 5002],
                             f"Expected FIFO sync responses [5001, 5002], got {sync_ids}")
            self.assertIsNotNone(read_pkt)
            ts, _attrs, addr, _alen, *_ = _unpack_busaccess_ext(read_pkt[5])
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, read_pkt[2], RP_PKT_FLAGS_RESPONSE, read_pkt[4],
                addr, 4, data=struct.pack("<I", 0xcafebabe), ts=ts,
            ))
            t.join(timeout=4)
            self.assertFalse(t.is_alive())
            self.assertTrue(qmp_resp)
            self.assertIn("cafebabe", qmp_resp[0])
        finally:
            for s in (conn, qmp, srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_dma_requester_id_zero_low16_fallback(self):
        """DMA with master_id whose low 16 bits are 0 must fall back to pci_requester_id()."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("remote-port-memory-master")

        bm_ready = threading.Event()
        done = threading.Event()

        def qtest(qt):
            # Enable Bus Master on remote-port-pci-device at 00:04.0 (BDF = 0x0020)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            bm_ready.set()
            self.assertTrue(done.wait(timeout=4))

        def peer(conn):
            self.assertTrue(bm_ready.wait(timeout=4))
            # Issue DMA write to remote-port-memory-master at 0xf0000000 with
            # 64-bit master_id = 0x10000 (non-zero, but low 16 bits are 0).
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7001, 0, RP_PCI_DEV_DMA,
                0xf0000000, 4, data=struct.pack("<I", 0x12345678),
                master_id=0x10000,
            ))

            # Expect forwarded MMIO write on channel 20 carrying requester_id.
            pkt = _recv_pkt(conn)
            self.assertIsNotNone(pkt)
            self.assertEqual((pkt[0], pkt[4]), (RP_CMD_WRITE, 40))
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            mid0, mid1, mid2 = struct.unpack(">HHI", pkt[5][36:44])
            mid = mid0 | (mid1 << 16) | (mid2 << 32)
            self.assertEqual(
                mid, 0x20,
                f"Expected fallback pci_requester_id 0x20, got {mid:#x}",
            )
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, ts=ts,
            ))

            # Receive DMA completion response.
            dma_rsp = _recv_pkt(conn)
            self.assertIsNotNone(dma_rsp)
            self.assertEqual((dma_rsp[0], dma_rsp[2]), (RP_CMD_WRITE, 7001))
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device",
                "remote-port-pci-device,id=rppci,addr=0x4,rp-adaptor0=rp0,"
                "rp-chan0=0,nr-mm-bars=1,bar-size0=0x1000",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=40,"
                "map-num=1,map-offset=0xf0000000,map-size=0x1000,relative=true",
            ],
            qtest, peer,
        )
        self.assertTrue(done.is_set())

    def test_pci_dma_use_rp_requester_id_opt_in(self):
        """With use-rp-requester-id=on, non-zero master_id overrides PCI BDF."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("intel-iommu")

        ir_ready = threading.Event()
        peer_done = threading.Event()

        ir_table_gpa = 0x100000
        dmar_base = 0xfed90000
        dmar_gcmd = dmar_base + 0x18
        dmar_irta = dmar_base + 0xb8
        vtd_gcmd_sirtp = 1 << 24
        vtd_gcmd_ire = 1 << 25
        irte_lo = 0x00400001
        irte_hi_pci_bdf = (1 << 18) | 0x0020  # 00:04.0

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            qt.writel(ir_table_gpa, irte_lo)
            qt.writel(ir_table_gpa + 4, 0)
            qt.writel(ir_table_gpa + 8, irte_hi_pci_bdf)
            qt.writel(ir_table_gpa + 12, 0)
            qt.writel(dmar_irta, ir_table_gpa)
            qt.writel(dmar_irta + 4, 0)
            qt.writel(dmar_gcmd, vtd_gcmd_sirtp)
            qt.writel(dmar_gcmd, vtd_gcmd_sirtp | vtd_gcmd_ire)
            ir_ready.set()
            self.assertTrue(peer_done.wait(timeout=4))

        def dma_write_resp(conn, pkt_id, master_id):
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, pkt_id, 0, RP_PCI_DEV_DMA, 0xfee00018, 4,
                attrs=RP_BUS_ATTR_EXT_BASE, data=b"\x00\x00\x00\x00",
                master_id=master_id,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, rsp_attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            return (rsp_attrs >> 8) & 0xf

        def peer(conn):
            self.assertTrue(ir_ready.wait(timeout=4))
            # Non-zero master_id 0x0055 overrides BDF 0x0020 -> rejected by VT-d IR
            self.assertEqual(
                dma_write_resp(conn, 7101, 0x0055), RP_RESP_BUS_GENERIC_ERROR,
                "use-rp-requester-id=on must override BDF with non-zero master_id",
            )
            # Explicit matching master_id 0x0020 succeeds
            self.assertEqual(
                dma_write_resp(conn, 7102, 0x0020), RP_RESP_OK,
                "use-rp-requester-id=on with matching master_id must succeed",
            )
            peer_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "intel-iommu,id=iommu0,intremap=on",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "use-rp-requester-id=on",
            ],
            qtest, peer,
        )
        self.assertTrue(peer_done.is_set())

    def test_malformed_hello_exit_off_disconnects_and_allows_reconnect(self):
        """Protocol disconnect with exit-on-disconnect=false must close the bad peer and accept a new one."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-badreconn-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-badreconn-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = c2 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Peer 1 sends a malformed RP_CMD_hello (len=0) and keeps its socket open.
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(3)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            c1.sendall(struct.pack(">5I", RP_CMD_HELLO, 0, 1, 0, 0))

            # QEMU must disconnect Peer 1 so it sees EOF.
            eof = c1.recv(16)
            self.assertEqual(eof, b"", f"Expected EOF on bad peer socket, got {eof!r}")

            # Peer 2 connects on the same server=on socket and must handshake & work.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(3)
            c2.connect(rp_sock)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2, "Replacement peer did not receive RP_CMD_hello")
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)

            res = []
            def do_read():
                res.append(qt.readl(0x10000000))
            t = threading.Thread(target=do_read)
            t.start()
            pkt = _recv_pkt(c2)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_READ)
            ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
            c2.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                addr, alen, data=struct.pack("<I", 0x55aa1234), ts=ts,
            ))
            t.join(timeout=4)
            self.assertEqual(res, [0x55aa1234])
        finally:
            for s in (c2, c1, qt_conn):
                if s is not None:
                    s.close()
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_memory_master_read_error_returns_all_ones(self):
        """Failed remote-port-memory-master reads (ret != MEMTX_OK) must return all-ones (~0)."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        done = threading.Event()

        def qtest(qt):
            val64 = qt.readq(0x10000000)
            self.assertEqual(val64, 0xffffffffffffffff,
                             f"Expected all-ones on 64-bit MMIO read error, got {val64:#x}")
            val32 = qt.readl(0x10000008)
            self.assertEqual(val32, 0xffffffff,
                             f"Expected 0xffffffff on 32-bit MMIO read error, got {val32:#x}")
            val16 = qt.readw(0x1000000c)
            self.assertEqual(val16, 0xffff,
                             f"Expected 0xffff on 16-bit MMIO read error, got {val16:#x}")
            val8 = qt.readb(0x1000000e)
            self.assertEqual(val8, 0xff,
                             f"Expected 0xff on 8-bit MMIO read error, got {val8:#x}")
            done.set()

        def peer(conn):
            for expected_off, expected_len in ((0x0, 8), (0x8, 4), (0xc, 2), (0xe, 1)):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual((pkt[0], pkt[4]), (RP_CMD_READ, 0))
                ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(pkt[5])
                self.assertEqual((addr, alen), (expected_off, expected_len))
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, pkt[2], RP_PKT_FLAGS_RESPONSE, pkt[4],
                    addr, alen,
                    attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_ADDR_ERROR << 8),
                    data=b"\x00" * alen, ts=ts,
                ))

        self._run_with_qtest_and_peer(
            [
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000,relative=true",
            ],
            qtest, peer,
        )
        self.assertTrue(done.is_set())

    def test_peer_sync_congested_defers_to_rp_process(self):
        """Congested socket in rp_pt_cmd_sync must defer to rp_process."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-cong-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        errors = []
        done = threading.Event()
        num_syncs = 500

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(5)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Send a burst of SYNC requests in one write without reading
                # replies yet so QEMU's AF_UNIX send buffer fills up.
                sbody = struct.pack(">Q", 0)
                burst = b"".join(
                    struct.pack(">5I", RP_CMD_SYNC, len(sbody), 2000 + i, 0, 0)
                    + sbody
                    for i in range(num_syncs)
                )
                conn.sendall(burst)
                time.sleep(0.25)

                # Drain all SYNC responses and verify strict wire ordering.
                for i in range(num_syncs):
                    rsp = _recv_pkt(conn)
                    self.assertIsNotNone(rsp)
                    self.assertEqual(rsp[0], RP_CMD_SYNC)
                    self.assertEqual(rsp[2], 2000 + i)
                    self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
                conn.close()
                done.set()
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        thread = threading.Thread(target=peer)
        thread.start()
        time.sleep(0.1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-trace", "rp_process",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=false",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        thread.join(timeout=10)
        proc.terminate()
        _, stderr = proc.communicate(timeout=3)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())
        stderr_text = stderr.decode("utf-8", errors="replace")
        self.assertIn("cmd=0x6", stderr_text,
                      "Expected congested RP_CMD_SYNC to defer to rp_process")

    def test_peer_reconnect_resets_child_device_state(self):
        """Reconnecting with exit-on-disconnect=false must reset child session state."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-reconn-state-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-reconn-state-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-gpio,id=gpio0,rp-adaptor0=rp0,rp-chan0=0,"
                "num-gpios=2,posted-updates=true",
                "-device",
                "remote-port-pci-device,id=rppci,rp-adaptor0=rp0,rp-chan0=10,"
                "addr=0x4,remote-config=on",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = c2 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            def serve_cfg(conn, cfg, stop_ev):
                while not stop_ev.is_set():
                    conn.settimeout(0.05)
                    try:
                        p = _recv_pkt(conn)
                    except socket.timeout:
                        continue
                    if p is None:
                        break
                    cmd, _, pid, _, dev, body = p
                    if cmd == RP_CMD_READ:
                        ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, data=bytes(cfg[addr:addr + alen]), ts=ts,
                        ))

            def walk_caps():
                visited = []
                ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
                while ptr != 0:
                    cid = qt.pci_cfg_readb(0, 4, 0, ptr)
                    visited.append((ptr, cid))
                    ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc
                return visited

            # Session 1: populate GPIO cache, assert PCI INTx, cache remote cap at 0xc0.
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(2)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)

            qt.cmd("set_irq_in /machine/peripheral/gpio0 unnamed-gpio-in 0 1")
            pkt1 = _recv_pkt(c1)
            self.assertIsNotNone(pkt1)
            self.assertEqual((pkt1[0], pkt1[4]), (RP_CMD_INTERRUPT, 0))

            ibody = struct.pack(">QQIB", 0, 0, 0, 1)
            c1.sendall(
                struct.pack(">5I", RP_CMD_INTERRUPT, len(ibody), 100,
                            RP_PKT_FLAGS_POSTED, 11) + ibody
            )
            time.sleep(0.05)

            cfg1 = bytearray(256)
            struct.pack_into("<H", cfg1, 0x06, 0x0010)
            cfg1[0x34] = 0xc0
            cfg1[0xc0] = 0x09
            cfg1[0xc1] = 0x00
            done1 = threading.Event()
            t1 = threading.Thread(target=serve_cfg, args=(c1, cfg1, done1))
            t1.start()
            status1 = qt.pci_cfg_readw(0, 4, 0, 0x06)
            caps1 = walk_caps()
            done1.set()
            t1.join(timeout=2)
            self.assertTrue(status1 & 0x0008, "Session 1 INTx must be asserted")
            self.assertIn((0xc0, 0x09), caps1)

            # Disconnect Session 1.
            c1.close()
            c1 = None
            time.sleep(0.15)

            # Session 2: reconnect and verify GPIO cache, PCI INTx, and cap cache reset.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(2)
            c2.connect(rp_sock)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2)
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)
            time.sleep(0.05)

            # Same-level GPIO update must be forwarded to the new peer.
            qt.cmd("set_irq_in /machine/peripheral/gpio0 unnamed-gpio-in 0 1")
            pkt2 = _recv_pkt(c2)
            self.assertIsNotNone(pkt2)
            self.assertEqual((pkt2[0], pkt2[4]), (RP_CMD_INTERRUPT, 0))

            # PCI INTx must be deasserted and remote cap chain re-queried (0xd0).
            cfg2 = bytearray(256)
            struct.pack_into("<H", cfg2, 0x06, 0x0010)
            cfg2[0x34] = 0xd0
            cfg2[0xd0] = 0x09
            cfg2[0xd1] = 0x00
            done2 = threading.Event()
            t2 = threading.Thread(target=serve_cfg, args=(c2, cfg2, done2))
            t2.start()
            status2 = qt.pci_cfg_readw(0, 4, 0, 0x06)
            caps2 = walk_caps()
            done2.set()
            t2.join(timeout=2)
            self.assertFalse(status2 & 0x0008, "Session 2 INTx must be cleared on reconnect")
            self.assertIn((0xd0, 0x09), caps2)
            self.assertNotIn(0xc0, [p for p, _ in caps2])
        finally:
            for s in (c1, c2, qt_conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_sync_pending_queue_bounded(self):
        """Pending peer RP_CMD_SYNC queue under icount must be bounded and preserve FIFO order."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-cap-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(1)
        errors = []
        reply_ids = []
        done = threading.Event()
        total_syncs = 70

        def peer():
            try:
                srv.settimeout(5)
                conn, _ = srv.accept()
                conn.settimeout(0.5)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Send 70 far-future SYNC requests (cap is 64).
                sbody = struct.pack(">Q", 10_000_000_000_000)
                for i in range(total_syncs):
                    conn.sendall(
                        struct.pack(">5I", RP_CMD_SYNC, len(sbody),
                                    5000 + i, 0, 0) + sbody
                    )

                while len(reply_ids) < total_syncs - 64:
                    rsp = _recv_pkt(conn)
                    self.assertIsNotNone(rsp)
                    self.assertEqual(rsp[0], RP_CMD_SYNC)
                    self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
                    reply_ids.append(rsp[2])
                conn.close()
                done.set()
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        thread = threading.Thread(target=peer)
        thread.start()
        time.sleep(0.1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=0", "-d", "guest_errors",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync-quantum=1000000",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        thread.join(timeout=8)
        proc.terminate()
        _, stderr = proc.communicate(timeout=3)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())
        self.assertEqual(reply_ids, list(range(5000, 5006)))
        stderr_text = stderr.decode("utf-8", errors="replace")
        self.assertIn("Too many pending peer syncs", stderr_text)

    def test_peer_half_close_write_error_clean_disconnect_and_reconnect(self):
        """Main-thread write error while RX thread is blocked must join RX before disconnect."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-halfclose-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-halfclose-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=0,"
                "map-num=1,map-offset=0x10000000,map-size=0x1000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = c2 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(4)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Session 1: half-close read side while keeping write side open so
            # rp_protocol_thread stays blocked in tcp_chr_sync_read() when the
            # main thread hits EPIPE in rp_write() and schedules rp_disconnect_bh.
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(2)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)
            time.sleep(0.05)

            c1.shutdown(socket.SHUT_RD)
            val = qt.readl(0x10000000)
            self.assertEqual(val, 0xffffffff)
            time.sleep(0.1)
            c1.close()
            c1 = None

            # Session 2: reconnect and verify normal MMIO traffic works cleanly.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(2)
            c2.connect(rp_sock)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2)
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)

            res2 = []
            def do_read2():
                res2.append(qt.readl(0x10000000))
            t2 = threading.Thread(target=do_read2)
            t2.start()
            pkt2 = _recv_pkt(c2)
            self.assertIsNotNone(pkt2)
            self.assertEqual(pkt2[0], RP_CMD_READ)
            ts2, _, addr2, alen2, _, _, _, _ = _unpack_busaccess_ext(pkt2[5])
            c2.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pkt2[2], RP_PKT_FLAGS_RESPONSE, pkt2[4],
                addr2, alen2, data=struct.pack("<I", 0x22222222), ts=ts2,
            ))
            t2.join(timeout=4)
            self.assertEqual(res2, [0x22222222])
        finally:
            for s in (c1, c2, qt_conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_deasserts_irqs_before_reconnect(self):
        """With exit-on-disconnect=false, peer disconnect must deassert stuck IRQs immediately."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-disc-irq-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-disc-irq-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-gpio,id=gpio0,rp-adaptor0=rp0,rp-chan0=0,num-gpios=2",
                "-device",
                "remote-port-pci-device,id=rppci,rp-adaptor0=rp0,rp-chan0=10,addr=0x4",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(2)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)
            qt.cmd("irq_intercept_out /machine/peripheral/gpio0")

            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(2)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)

            ibody = struct.pack(">QQIB", 0, 0, 0, 1)
            c1.sendall(
                struct.pack(">5I", RP_CMD_INTERRUPT, len(ibody), 100,
                            RP_PKT_FLAGS_POSTED, 0) + ibody
            )
            c1.sendall(
                struct.pack(">5I", RP_CMD_INTERRUPT, len(ibody), 101,
                            RP_PKT_FLAGS_POSTED, 11) + ibody
            )

            self.assertEqual(qt._f.readline().decode().strip(), "IRQ raise 0")
            self.assertTrue(qt.pci_cfg_readw(0, 4, 0, 0x06) & 0x0008)

            # Disconnect without reconnecting; both GPIO out and PCI INTx must drop.
            c1.close()
            c1 = None
            self.assertEqual(qt._f.readline().decode().strip(), "IRQ lower 0")
            self.assertFalse(qt.pci_cfg_readw(0, 4, 0, 0x06) & 0x0008)
        finally:
            for s in (c1, qt_conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_disconnect_discards_queued_stale_irqs(self):
        """Queued IRQ packets from a disconnecting peer must not re-assert after disconnect."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-disc-stale-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-disc-stale-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device",
                "remote-port-pci-device,id=rppci,rp-adaptor0=rp0,rp-chan0=10,addr=0x4",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(2)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            caps = struct.pack(">3I", CAP_BUSACCESS_EXT_BASE,
                               CAP_BUSACCESS_EXT_BYTE_EN,
                               CAP_WIRE_POSTED_UPDATES)
            hello_body = struct.pack(">HHIHH", 4, 3, 20 + len(caps), 3, 0) + caps
            hello_pkt = struct.pack(">5I", RP_CMD_HELLO, len(hello_body), 1, 0, 0) + hello_body
            ibody = struct.pack(">QQIB", 0, 0, 0, 1)

            for attempt in range(25):
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.settimeout(2)
                c.connect(rp_sock)
                hello = _recv_pkt(c)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                irq_pkt = (
                    struct.pack(">5I", RP_CMD_INTERRUPT, len(ibody),
                                100 + attempt, RP_PKT_FLAGS_POSTED, 11) + ibody
                )
                # Send HELLO + posted INTx assert and close immediately so
                # disconnect_bh races with the queued rx_queue packet.
                c.sendall(hello_pkt + irq_pkt)
                c.close()
                time.sleep(0.03)
                status = qt.pci_cfg_readw(0, 4, 0, 0x06)
                self.assertFalse(
                    status & 0x0008,
                    f"PCI INTx stuck asserted after disconnect on attempt {attempt} "
                    f"(PCI_STATUS=0x{status:04x})",
                )
        finally:
            if qt_conn is not None:
                try:
                    qt_conn.close()
                except OSError:
                    pass
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_peer_reconnect_reanchors_clock_and_min_clk(self):
        """Reconnecting a new peer must re-anchor clk_base and clear stale min_clk."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        rp_sock = self._sock_path(f"rp-reconn-clk-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-reconn-clk-{time.monotonic_ns()}.sock")
        for p in (rp_sock, qt_sock):
            if os.path.exists(p):
                os.unlink(p)

        proc = subprocess.Popen(
            [
                self.qemu_bin, "-M", "q35", "-accel", "qtest",
                "-display", "none", "-nodefaults",
                "-qtest", f"unix:{qt_sock},server=on,wait=off",
                "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
                "-device", "pcie-root-port,id=rp_port,slot=1,addr=0x2",
                "-device",
                "remote-port-pci-device,id=rppci,bus=rp_port,"
                "rp-adaptor0=rp0,rp-chan0=10,reset-hold-ns=50000000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        c1 = c2 = qt_conn = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                os.path.exists(rp_sock) and os.path.exists(qt_sock)
            ):
                time.sleep(0.02)

            qt_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qt_conn.settimeout(2)
            qt_conn.connect(qt_sock)
            qt = _QTestClient(qt_conn)

            # Session 1: advance QEMU_CLOCK_VIRTUAL by 20ms and also advance min_clk
            # by 50ms via a Secondary Bus Reset on the root port.
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(2)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)
            # Round-trip a SYNC so peer HELLO is guaranteed processed before SBR.
            sync_body = struct.pack(">Q", 0)
            c1.sendall(
                struct.pack(">5I", RP_CMD_SYNC, len(sync_body), 2, 0, 0) + sync_body
            )
            rsp1 = _recv_pkt(c1)
            self.assertIsNotNone(rsp1)
            self.assertEqual(rsp1[0], RP_CMD_SYNC)

            qt.cmd("clock_step 20000000")
            # Trigger Secondary Bus Reset to also advance s->min_clk by reset-hold-ns (50ms).
            bctl = qt.pci_cfg_readw(0, 2, 0, 0x3e)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl | 0x0040)
            qt.pci_cfg_writew(0, 2, 0, 0x3e, bctl & ~0x0040)
            c1.close()
            c1 = None
            time.sleep(0.05)

            # Session 2: new peer connects starting at its own t=0.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(2)
            c2.connect(rp_sock)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2)
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)

            sync_body = struct.pack(">Q", 0)
            c2.sendall(
                struct.pack(">5I", RP_CMD_SYNC, len(sync_body), 2, 0, 0) + sync_body
            )
            rsp = _recv_pkt(c2)
            self.assertIsNotNone(rsp)
            self.assertEqual(rsp[0], RP_CMD_SYNC)
            self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)
            (rsp_ts,) = struct.unpack(">Q", rsp[5][:8])
            self.assertLess(
                rsp_ts, 1_000_000,
                f"Reconnected peer received stale timestamp {rsp_ts} ns "
                f"(expected near 0 ns after session re-anchor)",
            )
        finally:
            for s in (c1, c2, qt_conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            proc.terminate()
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pci_remote_config_drops_overflowing_multibyte_cap(self):
        """Multi-byte remote PCI caps extending past 0x100 must be dropped."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)  # PCI_STATUS_CAP_LIST

        # Remote chain:
        #   0xf8: Vendor-Specific (0x09), next=0xfc, len=16 (0xf8..0x107 overflows 0x100)
        #   0xfc: PM cap (0x01, 8 bytes: 0xfc..0x103 overflows 0x100), next=0xd0
        #   0xd0: valid Vendor-Specific (0x09), next=0x00, len=8 (0xd0..0xd7 fits)
        cfg_space[0x34] = 0xf8
        cfg_space[0xf8] = 0x09
        cfg_space[0xf9] = 0xfc
        cfg_space[0xfa] = 16
        cfg_space[0xfc] = 0x01
        cfg_space[0xfd] = 0xd0
        cfg_space[0xd0] = 0x09
        cfg_space[0xd1] = 0x00
        cfg_space[0xd2] = 8

        def qtest(qt):
            visited = []
            ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
            while ptr != 0:
                self.assertNotIn(ptr, visited)
                visited.append(ptr)
                ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc

            self.assertNotIn(0xf8, visited,
                             f"Overflowing 16-byte Vendor cap at 0xf8 was not dropped: {visited}")
            self.assertNotIn(0xfc, visited,
                             f"Overflowing 8-byte PM cap at 0xfc was not dropped: {visited}")
            self.assertIn(0xd0, visited,
                          f"Valid remote cap at 0xd0 missing from chain: {visited}")
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )

    def test_pci_remote_config_standard_cap_sizes(self):
        """Standard PCI cap sizes (SSVID, AGP, PCIX, AF) must be enforced accurately."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        struct.pack_into("<H", cfg_space, 0x06, 0x0010)  # PCI_STATUS_CAP_LIST

        # Remote chain:
        #   0xfc: SSVID (0x0d, 8 bytes: 0xfc..0x103 overflows 0x100), next=0xf8
        #   0xf8: AGP (0x02, 12 bytes: 0xf8..0x103 overflows 0x100), next=0xd0
        #   0xd0: AF (0x13, 6 bytes: 0xd0..0xd5 valid), next=0xd8
        #   0xd8: PCIX (0x07, 8 bytes: 0xd8..0xdf valid), next=0x00
        cfg_space[0x34] = 0xfc
        cfg_space[0xfc] = 0x0d
        cfg_space[0xfd] = 0xf8
        cfg_space[0xf8] = 0x02
        cfg_space[0xf9] = 0xd0
        cfg_space[0xd0] = 0x13
        cfg_space[0xd1] = 0xd8
        cfg_space[0xd2] = 0x06
        cfg_space[0xd8] = 0x07
        cfg_space[0xd9] = 0x00

        def qtest(qt):
            visited = []
            ptr = qt.pci_cfg_readb(0, 4, 0, 0x34) & 0xfc
            while ptr != 0:
                self.assertNotIn(ptr, visited)
                visited.append(ptr)
                ptr = qt.pci_cfg_readb(0, 4, 0, ptr + 1) & 0xfc

            self.assertNotIn(0xfc, visited,
                             f"Overflowing 8-byte SSVID cap at 0xfc was not dropped: {visited}")
            self.assertNotIn(0xf8, visited,
                             f"Overflowing 12-byte AGP cap at 0xf8 was not dropped: {visited}")
            self.assertIn(0xd0, visited,
                          f"Valid 6-byte AF cap at 0xd0 was wrongly dropped: {visited}")
            self.assertIn(0xd8, visited,
                          f"Valid 8-byte PCIX cap at 0xd8 missing from chain: {visited}")
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "msi-vectors=2,remote-config=on",
            ],
            qtest, peer,
        )
        self.assertTrue(done.is_set())

    def test_pci_remote_config_with_snoop_does_not_leak_local_writes(self):
        """remote-config=on with snoop-config=on must not forward local cap/BAR writes."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        cfg_space = bytearray(256)
        struct.pack_into("<I", cfg_space, 0x00, 0xbeefcafe)
        forwarded_writes = []

        def qtest(qt):
            # Local MSI cap is at 0x7c; writing MSI control must stay local.
            local_msi = qt.pci_find_cap(0, 4, 0, PCI_CAP_ID_MSI)
            self.assertEqual(local_msi, 0x7c)
            mctl = qt.pci_cfg_readw(0, 4, 0, local_msi + 2)
            qt.pci_cfg_writew(0, 4, 0, local_msi + 2, mctl | 0x0001)
            # Local BAR0 write must stay local.
            qt.pci_cfg_writel(0, 4, 0, 0x10, 0xe0000000)
            # PCI_COMMAND write must still be forwarded.
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0006)
            # Non-emulated vendor register at 0xe0 must still be forwarded.
            qt.pci_cfg_writel(0, 4, 0, 0xe0, 0x12345678)
            done.set()

        def peer(conn):
            while not done.is_set():
                conn.settimeout(0.1)
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pkt_id, _, dev, body = pkt
                if cmd == RP_CMD_INTERRUPT:
                    continue
                ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                if cmd == RP_CMD_READ:
                    rdata = bytes(cfg_space[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, data=rdata, ts=ts,
                    ))
                elif cmd == RP_CMD_WRITE:
                    forwarded_writes.append((addr, alen))
                    cfg_space[addr:addr + alen] = data[:alen]
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pkt_id, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "nr-mm-bars=1,bar-size0=0x1000,msi-vectors=2,"
                           "remote-config=on,snoop-config=on",
            ],
            qtest, peer,
        )

        self.assertFalse(
            any(a <= 0x7e < a + l for a, l in forwarded_writes),
            f"Local MSI cap write leaked to remote: {forwarded_writes}",
        )
        self.assertFalse(
            any(a <= 0x10 < a + l for a, l in forwarded_writes),
            f"Local BAR0 write leaked to remote: {forwarded_writes}",
        )
        self.assertTrue(
            any(a <= 0x04 < a + l for a, l in forwarded_writes),
            f"PCI_COMMAND write was not forwarded: {forwarded_writes}",
        )
        self.assertTrue(
            any(a <= 0xe0 < a + l for a, l in forwarded_writes),
            f"Non-emulated register write was not forwarded: {forwarded_writes}",
        )

    def test_rp_process_reentrant_disconnect_no_abort(self):
        """Disconnect BH running during nested aio_poll inside rp_process must not abort."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("remote-port-memory-master")
        self.require_device("virtio-scsi-pci")

        rp_sock = self._sock_path(f"rp-reent-disc-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-reent-disc-{time.monotonic_ns()}.sock")

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)
        qt_srv.settimeout(5)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-display", "none", "-nodefaults", "-M", "pc", "-accel", "qtest",
                "-qtest", f"unix:{qt_sock}",
                "-chardev", f"socket,id=rpchr,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpchr,exit-on-disconnect=false",
                "-device", "remote-port-pci-device,id=rppci,addr=0x4,rp-adaptor0=rp0,"
                           "rp-chan0=0,nr-mm-bars=1,bar-size0=0x1000",
                "-device", "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=40,"
                           "map-num=1,map-offset=0xe0003000,map-size=0x1000,relative=true",
                "-device", "virtio-scsi-pci,id=vscsi,addr=0x5",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        qts = None
        conn1 = None
        conn2 = None
        try:
            qts, _ = qt_srv.accept()
            qt = _QTestClient(qts)

            deadline = time.monotonic() + 5
            while not os.path.exists(rp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)

            # Enable Bus Master on remote-port-pci-device (00:04.0)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            # Map virtio-scsi-pci (00:05.0) BAR4 at 0xe0004000 and enable MEM
            qt.pci_cfg_writel(0, 5, 0, 0x20, 0xe0004000)
            qt.pci_cfg_writel(0, 5, 0, 0x24, 0)
            qt.pci_cfg_writew(0, 5, 0, 0x04, 0x0002)

            conn1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn1.settimeout(5)
            conn1.connect(rp_sock)
            _send_hello(conn1)
            pkt = _recv_pkt(conn1)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)

            # Single 25-byte DMA write spanning 0xe0003ffc..0xe0004014:
            # 1) 0xe0003ffc..0xe0003fff hits remote-port-memory-master (waits in rp_dev_wait_slot)
            # 2) Closing conn1 wakes rp_dev_wait_slot and schedules rp_disconnect_bh
            # 3) 0xe0004000..0xe0004014 writes STATUS=0 to virtio-scsi-pci, invoking
            #    virtio_scsi_reset -> aio_wait_bh_oneshot -> aio_poll -> rp_disconnect_bh
            #    while still inside rp_process().
            conn1.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 9001, 0, RP_PCI_DEV_DMA,
                0xe0003ffc, 25, data=bytes(25),
            ))
            mm_pkt = _recv_pkt(conn1)
            self.assertIsNotNone(mm_pkt)
            self.assertEqual((mm_pkt[0], mm_pkt[4]), (RP_CMD_WRITE, 40))

            conn1.close()
            conn1 = None

            # Verify QEMU stayed alive and accepts a reconnecting peer
            conn2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn2.settimeout(5)
            deadline = time.monotonic() + 5
            while True:
                try:
                    conn2.connect(rp_sock)
                    break
                except OSError:
                    if time.monotonic() >= deadline or proc.poll() is not None:
                        raise
                    time.sleep(0.02)

            self.assertIsNone(proc.poll(), "QEMU aborted during reentrant disconnect in rp_process")
            _send_hello(conn2)
            pkt2 = _recv_pkt(conn2)
            self.assertIsNotNone(pkt2)
            self.assertEqual(pkt2[0], RP_CMD_HELLO)

            # Issue a simple DMA read on the new session to confirm rx_queue is healthy
            conn2.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9002, 0, RP_PCI_DEV_DMA, 0x1000, 4,
            ))
            rsp2 = _recv_pkt(conn2)
            self.assertIsNotNone(rsp2)
            self.assertEqual((rsp2[0], rsp2[2]), (RP_CMD_READ, 9002))
        finally:
            for s in (conn1, conn2, qts, qt_srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)
    def test_gpio_irq_base_rejects_lt_minus_one(self):
        """remote-port-gpio irq-base values less than -1 must fail realize."""
        self.require_device("remote-port")
        self.require_device("remote-port-gpio")

        self._assert_realize_error(
            ["-device", "remote-port-gpio,rp-adaptor0=rp0,rp-chan0=0,"
                        "num-gpios=4,irq-base=-2"],
            "irq-base (-2) must be >= -1",
        )


    def test_peer_sync_pending_cancel_and_reconnect(self):
        """Canceling queued pending peer syncs on disconnect must preserve count and allow reconnect."""
        self.require_device("remote-port")
        rp_sock = self._sock_path(f"rp-sync-cancel-{time.monotonic_ns()}.sock")
        if os.path.exists(rp_sock):
            os.unlink(rp_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(rp_sock)
        srv.listen(2)
        errors = []
        done = threading.Event()

        def peer():
            try:
                srv.settimeout(5)
                # Session 1: queue far-future peer SYNCs, then disconnect abruptly.
                conn1, _ = srv.accept()
                conn1.settimeout(2)
                hello = _recv_pkt(conn1)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn1)

                sbody = struct.pack(">Q", 10_000_000_000_000)
                for i in range(8):
                    conn1.sendall(
                        struct.pack(">5I", RP_CMD_SYNC, len(sbody),
                                    6000 + i, 0, 0) + sbody
                    )
                time.sleep(0.1)
                conn1.close()

                # Session 2: reconnect and verify immediate SYNC reply still works.
                conn2, _ = srv.accept()
                conn2.settimeout(3)
                hello2 = _recv_pkt(conn2)
                self.assertIsNotNone(hello2)
                self.assertEqual(hello2[0], RP_CMD_HELLO)
                _send_hello(conn2)

                sbody0 = struct.pack(">Q", 0)
                conn2.sendall(
                    struct.pack(">5I", RP_CMD_SYNC, len(sbody0),
                                7001, 0, 0) + sbody0
                )
                rsp = None
                for _ in range(8):
                    pkt = _recv_pkt(conn2)
                    self.assertIsNotNone(pkt)
                    if pkt[0] == RP_CMD_SYNC and (pkt[3] & RP_PKT_FLAGS_RESPONSE):
                        rsp = pkt
                        break
                    if pkt[0] == RP_CMD_SYNC and not (pkt[3] & RP_PKT_FLAGS_RESPONSE):
                        conn2.sendall(
                            struct.pack(">5I", RP_CMD_SYNC, len(pkt[5]),
                                        pkt[2], RP_PKT_FLAGS_RESPONSE,
                                        pkt[4]) + pkt[5]
                        )
                self.assertIsNotNone(rsp)
                self.assertEqual(rsp[2], 7001)
                conn2.close()
                done.set()
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        thread = threading.Thread(target=peer)
        thread.start()
        time.sleep(0.1)
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=0",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},reconnect-ms=50",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync-quantum=1000000,exit-on-disconnect=off",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        thread.join(timeout=10)
        proc.terminate()
        proc.communicate(timeout=3)
        self.assertEqual(errors, [])
        self.assertTrue(done.is_set())


    def test_pci_intx_requires_irq_channel(self):
        """Enabling legacy INTx (irq-pin > 0) must fail realize when RP_PCI_DEV_IRQ >= nr-devs."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-devs=1,nr-mm-bars=0,irq-pin=1"],
            "requires channel offset 1 >= nr-devs (1)",
        )


    def test_pci_msix_bar_rejects_lt_minus_one(self):
        """msix-bar values less than -1 must fail realize instead of auto-selecting."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "msix-vectors=4,msix-bar=-2"],
            "msix-bar (-2) must be between 0 and 5",
        )


    def test_pci_msi_msix_requires_irq_channel(self):
        """Enabling MSI or MSI-X must fail realize when RP_PCI_DEV_IRQ >= nr-devs."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-devs=1,nr-mm-bars=0,msi-vectors=1"],
            "requires channel offset 1 >= nr-devs (1)",
        )
        self._assert_realize_error(
            ["-device", "remote-port-pci-device,rp-adaptor0=rp0,"
                        "nr-devs=1,nr-mm-bars=0,msix-vectors=1"],
            "requires channel offset 1 >= nr-devs (1)",
        )



    def test_pci_remote_config_straddling_write_splits_emulated_bytes(self):
        """A multi-byte config write straddling emulated and remote bytes must only forward remote bytes."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        seen_writes = []

        def qtest_fn(qt):
            # 0x3c (PCI_INTERRUPT_LINE) and 0x3d (PCI_INTERRUPT_PIN) are
            # QEMU-emulated (0xff); 0x3e (MIN_GNT) and 0x3f (MAX_LAT) are remote.
            qt.pci_cfg_writel(0, 4, 0, 0x3c, 0x11223344)
            # Pure remote 4-byte write at 0x2c must still forward intact.
            qt.pci_cfg_writel(0, 4, 0, 0x2c, 0xaabbccdd)
            # Pure PCI_COMMAND write (0x04, 2 bytes) must still forward intact.
            qt.pci_cfg_writel(0, 4, 0, 0x04, 0x00000007)
            done.set()

        def peer_fn(conn):
            while len(seen_writes) < 3:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                    seen_writes.append((addr, alen, data))
                    if not (flags & RP_PKT_FLAGS_POSTED):
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, ts=ts,
                        ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_fn, peer_fn,
        )
        self.assertEqual(seen_writes, [
            (0x3e, 2, struct.pack("<H", 0x1122)),
            (0x2c, 4, struct.pack("<I", 0xaabbccdd)),
            (0x04, 4, struct.pack("<I", 0x00000007)),
        ])


    def test_pci_remote_config_straddling_write_uses_valid_widths(self):
        """A straddling config write leaving 3 remote bytes must split into valid aligned widths (1B + 2B)."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        seen_writes = []

        def qtest_fn(qt):
            # 0x34 (PCI_CAPABILITY_LIST) is QEMU-emulated (0xff);
            # 0x35..0x37 are 3 remote bytes -> must split into 1B @ 0x35 + 2B @ 0x36.
            qt.pci_cfg_writel(0, 4, 0, 0x34, 0x44332211)
            done.set()

        def peer_fn(conn):
            while len(seen_writes) < 2:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                    seen_writes.append((addr, alen, data))
                    if not (flags & RP_PKT_FLAGS_POSTED):
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, ts=ts,
                        ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_fn, peer_fn,
        )
        self.assertEqual(seen_writes, [
            (0x35, 1, struct.pack("<B", 0x22)),
            (0x36, 2, struct.pack("<H", 0x4433)),
        ])

    def test_pci_remote_config_aligned_dword_write(self):
        """An aligned 4-byte remote config write must forward cleanly without UB shift."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        seen_writes = []

        def qtest_fn(qt):
            # 0x80..0x83 are 4 remote bytes (emulated_config_bits == 0),
            # exercising the chunk_len == 4 path in rp_pci_write_config().
            qt.pci_cfg_writel(0, 4, 0, 0x80, 0xdeadbeef)
            done.set()

        def peer_fn(conn):
            while len(seen_writes) < 1:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, data, _ = _unpack_busaccess_ext(body)
                    seen_writes.append((addr, alen, data))
                    if not (flags & RP_PKT_FLAGS_POSTED):
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, ts=ts,
                        ))
            self.assertTrue(done.wait(timeout=4))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_fn, peer_fn,
        )
        self.assertEqual(seen_writes, [
            (0x80, 4, struct.pack("<I", 0xdeadbeef)),
        ])


    def test_pci_remote_cap_malformed_next_ptr_sanitized_uncached(self):
        """A malformed remote capability next pointer (< 0x40) must be sanitized even on the first uncached read."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        # Remote config space: cap list starts at 0x80 with Vendor-Specific cap (0x09),
        # whose next pointer is malformed (0x20 < PCI_CONFIG_HEADER_SIZE).
        cfg = bytearray(256)
        cfg[0x06] = 0x10  # PCI_STATUS_CAP_LIST
        cfg[0x34] = 0x80  # PCI_CAPABILITY_LIST -> 0x80
        cfg[0x80] = 0x09  # PCI_CAP_ID_VNDR
        cfg[0x81] = 0x20  # Malformed next pointer (< 0x40)
        cfg[0x82] = 0x04  # Vendor cap length

        read_val = {}
        done = threading.Event()

        def qtest_fn(qt):
            # Read capability header at 0x80 directly before any read of 0x34
            # (so s->remote_cap_cached is still false).
            read_val["cap_hdr"] = qt.pci_cfg_readl(0, 4, 0, 0x80)
            done.set()

        def peer_fn(conn):
            conn.settimeout(0.2)
            while not done.is_set():
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    data = bytes(cfg[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts, data=data,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_fn, peer_fn,
        )
        self.assertEqual(read_val["cap_hdr"] & 0xff, 0x09)
        self.assertEqual((read_val["cap_hdr"] >> 8) & 0xff, 0x00)


    def test_pci_remote_cap_sanitized_without_local_caps(self):
        """Malformed remote capability pointers must be sanitized even when QEMU has no local caps."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        # Conventional PCI with msi-vectors=0, msix-vectors=0 => s->local_cap_tail == 0.
        # Remote config space exposes a malformed cap chain:
        #   PCI_CAPABILITY_LIST = 0x81 (unaligned -> 0x80)
        #   0x80: VNDR cap with malformed next pointer 0x20 (< 0x40).
        cfg = bytearray(256)
        cfg[0x06] = 0x10  # PCI_STATUS_CAP_LIST
        cfg[0x34] = 0x81  # Unaligned cap pointer
        cfg[0x80] = 0x09  # PCI_CAP_ID_VNDR
        cfg[0x81] = 0x20  # Malformed next pointer (< 0x40)
        cfg[0x82] = 0x04  # Vendor cap length

        read_val = {}
        done = threading.Event()

        def qtest_fn(qt):
            read_val["cap_ptr"] = qt.pci_cfg_readb(0, 4, 0, 0x34)
            read_val["cap_hdr"] = qt.pci_cfg_readl(0, 4, 0, 0x80)
            done.set()

        def peer_fn(conn):
            conn.settimeout(0.2)
            while not done.is_set():
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    data = bytes(cfg[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts, data=data,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on,msi-vectors=0,msix-vectors=0",
            ],
            qtest_fn, peer_fn,
            machine="pc",
        )
        self.assertEqual(read_val["cap_ptr"], 0x80)
        self.assertEqual(read_val["cap_hdr"] & 0xff, 0x09)
        self.assertEqual((read_val["cap_hdr"] >> 8) & 0xff, 0x00)


    def test_pci_remote_cfg_read_error_preserves_all_ones_without_extra_rpcs(self):
        """Failed remote config reads must preserve all-1s for remote bytes without extra RPCs."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        read_val = {}
        rpc_addrs = []
        done = threading.Event()

        def qtest_fn(qt):
            read_val["cap_ptr"] = qt.pci_cfg_readb(0, 4, 0, 0x34)
            read_val["status"] = qt.pci_cfg_readw(0, 4, 0, 0x06)
            read_val["cap_hdr"] = qt.pci_cfg_readl(0, 4, 0, 0x80)
            done.set()

        def peer_fn(conn):
            conn.settimeout(0.2)
            while not done.is_set():
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    rpc_addrs.append((addr, alen))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, 0,
                        attrs=RP_BUS_ATTR_EXT_BASE | (RP_RESP_ADDR_ERROR << 8),
                        ts=ts,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on,msi-vectors=0,msix-vectors=0",
            ],
            qtest_fn, peer_fn,
            machine="pc",
        )
        self.assertEqual(read_val["cap_ptr"], 0xff)
        self.assertTrue(read_val["status"] & 0x0010,
                        f"expected PCI_STATUS_CAP_LIST preserved in error status=0x{read_val['status']:04x}")
        self.assertEqual(read_val["cap_hdr"], 0xffffffff)
        self.assertEqual(rpc_addrs, [(0x34, 4), (0x04, 4), (0x80, 4)])

    def test_rp_process_reentrant_disconnect_large_pkt_no_uaf(self):
        """Reentrant disconnect during >64 KiB DMA write must not UAF or corrupt new session."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("remote-port-memory-master")
        self.require_device("virtio-scsi-pci")

        rp_sock = self._sock_path(f"rp-reent-big-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-reent-big-{time.monotonic_ns()}.sock")

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)
        qt_srv.settimeout(5)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-display", "none", "-nodefaults", "-M", "pc", "-accel", "qtest",
                "-qtest", f"unix:{qt_sock}",
                "-chardev", f"socket,id=rpchr,path={rp_sock},server=on,wait=off",
                "-device", "remote-port,id=rp0,chrdev-id=rpchr,exit-on-disconnect=false",
                "-device", "remote-port-pci-device,id=rppci,addr=0x4,rp-adaptor0=rp0,"
                           "rp-chan0=0,nr-mm-bars=1,bar-size0=0x1000",
                "-device", "remote-port-memory-master,id=mm,rp-adaptor0=rp0,rp-chan0=40,"
                           "map-num=1,map-offset=0xe0003000,map-size=0x1000,relative=true",
                "-device", "virtio-scsi-pci,id=vscsi,addr=0x5",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        qts = None
        conn1 = None
        conn2 = None
        try:
            qts, _ = qt_srv.accept()
            qt = _QTestClient(qts)

            deadline = time.monotonic() + 5
            while not os.path.exists(rp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)

            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            qt.pci_cfg_writel(0, 5, 0, 0x20, 0xe0004000)
            qt.pci_cfg_writel(0, 5, 0, 0x24, 0)
            qt.pci_cfg_writew(0, 5, 0, 0x04, 0x0002)

            conn1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn1.settimeout(5)
            conn1.connect(rp_sock)
            _send_hello(conn1)
            pkt = _recv_pkt(conn1)
            self.assertIsNotNone(pkt)
            self.assertEqual(pkt[0], RP_CMD_HELLO)

            # 128 KiB (> 64 KiB RP_DPKT_SHRINK_THRESHOLD) DMA write spanning
            # 0xe0003ffc..0xe0023ffb: hits mm at 0xe0003ffc, disconnect wakes
            # it and schedules rp_disconnect_bh, then 0xe0004000..0xe0004014
            # triggers virtio_scsi_reset -> aio_poll -> rp_disconnect_bh while
            # dma_memory_rw() still has ~128 KiB left to read from the packet.
            big_payload = bytes(128 * 1024)
            conn1.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 9101, 0, RP_PCI_DEV_DMA,
                0xe0003ffc, len(big_payload), data=big_payload,
            ))
            mm_pkt = _recv_pkt(conn1)
            self.assertIsNotNone(mm_pkt)
            self.assertEqual((mm_pkt[0], mm_pkt[4]), (RP_CMD_WRITE, 40))

            conn1.close()
            conn1 = None

            # Rapid reconnect and immediate packet into slot 0 must be isolated.
            conn2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn2.settimeout(5)
            deadline = time.monotonic() + 5
            while True:
                try:
                    conn2.connect(rp_sock)
                    break
                except OSError:
                    if time.monotonic() >= deadline or proc.poll() is not None:
                        raise
                    time.sleep(0.01)

            self.assertIsNone(proc.poll(), "QEMU crashed/UAF during large-pkt reentrant disconnect")
            _send_hello(conn2)
            pkt2 = _recv_pkt(conn2)
            self.assertIsNotNone(pkt2)
            self.assertEqual(pkt2[0], RP_CMD_HELLO)

            pat = bytes(((i * 19 + 5) & 0xff) for i in range(4096))
            conn2.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 9102, 0, RP_PCI_DEV_DMA, 0x200000, len(pat),
                data=pat,
            ))
            wrsp = _recv_pkt(conn2)
            self.assertIsNotNone(wrsp)
            self.assertEqual((wrsp[0], wrsp[2]), (RP_CMD_WRITE, 9102))

            conn2.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9103, 0, RP_PCI_DEV_DMA, 0x200000, len(pat),
            ))
            rrsp = _recv_pkt(conn2)
            self.assertIsNotNone(rrsp)
            self.assertEqual((rrsp[0], rrsp[2]), (RP_CMD_READ, 9103))
            self.assertEqual(_unpack_busaccess_ext(rrsp[5])[6], pat)
        finally:
            for s in (conn1, conn2, qts, qt_srv):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
            for p in (rp_sock, qt_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_iommu_large_dma_read_zero_copy(self):
        """Multi-page DMA read (>4 KiB) across contiguous and scattered VT-d pages."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("intel-iommu")

        iommu_ready = threading.Event()
        peer_done = threading.Event()

        # VT-d root/context/4-level page tables in guest RAM for bus 0, devfn 0x20 (00:04.0).
        dmar_base = 0xfed90000
        dmar_gcmd = dmar_base + 0x18
        dmar_rtaddr = dmar_base + 0x20
        vtd_gcmd_srtp = 1 << 30
        vtd_gcmd_te = 1 << 31

        root_gpa = 0x100000
        ctx_gpa = 0x101000
        pml4_gpa = 0x102000
        pdpt_gpa = 0x103000
        pd_gpa = 0x104000
        pt_gpa = 0x105000

        # Map IOVA 0x0000..0x3fff (16 KiB = 4 pages):
        #   page 0 -> 0x200000, page 1 -> 0x201000 (contiguous pair -> coalesced!)
        #   page 2 -> 0x208000, page 3 -> 0x203000 (scattered -> multi-iovec writev!)
        page_gpas = (0x200000, 0x201000, 0x208000, 0x203000)
        expected = b"".join(
            bytes(((p * 61 + i * 17 + 3) & 0xff) for i in range(4096))
            for p in range(len(page_gpas))
        )

        def write64(qt, addr, val):
            qt.writel(addr, val & 0xffffffff)
            qt.writel(addr + 4, (val >> 32) & 0xffffffff)

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            for tbl in (root_gpa, ctx_gpa, pml4_gpa, pdpt_gpa, pd_gpa, pt_gpa):
                qt.cmd(f"memset 0x{tbl:x} 0x1000 0x00")
            write64(qt, root_gpa, ctx_gpa | 1)
            write64(qt, root_gpa + 8, 0)
            ctx_off = ctx_gpa + 0x20 * 16
            write64(qt, ctx_off, pml4_gpa | 1)
            write64(qt, ctx_off + 8, 2 | (1 << 8))
            write64(qt, pml4_gpa, pdpt_gpa | 0x3)
            write64(qt, pdpt_gpa, pd_gpa | 0x3)
            write64(qt, pd_gpa, pt_gpa | 0x3)
            for idx, gpa in enumerate(page_gpas):
                write64(qt, pt_gpa + idx * 8, gpa | 0x3)
                chunk = expected[idx * 4096:(idx + 1) * 4096]
                qt.cmd(f"write 0x{gpa:x} 0x1000 0x{chunk.hex()}")
            write64(qt, dmar_rtaddr, root_gpa)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp | vtd_gcmd_te)
            iommu_ready.set()
            self.assertTrue(peer_done.wait(timeout=8))

        def peer(conn):
            self.assertTrue(iommu_ready.wait(timeout=6))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9201, 0, RP_PCI_DEV_DMA,
                addr=0x0, length=len(expected),
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, len(expected))
            self.assertEqual(rdata, expected)
            peer_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "intel-iommu,id=iommu0",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4",
            ],
            qtest, peer,
        )
        self.assertTrue(peer_done.is_set())

    def test_rx_buffered_burst_and_large_writev_dma_read(self):
        """Buffered RX handles bursts; large DMA reads use zero-copy writev and safe fallback."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        sizes = (4096, 65536, 128 * 1024)
        patterns = {
            sz: bytes(((i * 73 + sz) & 0xff) for i in range(sz))
            for sz in sizes
        }
        base_addr = 0x200000
        # High address likely to span end of default RAM or hit unmapped MMIO.
        fault_addr = 0x40000000 - 2048

        def qtest(qt):
            self.assertTrue(done.wait(timeout=8))

        def peer(conn):
            # 1) Send 128 pipelined SYNC packets in a single sendall() burst.
            burst = b"".join(_pack_sync(5000 + i, 0, 0, 0) for i in range(128))
            conn.sendall(burst)
            for i in range(128):
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 5000 + i))
                self.assertTrue(rsp[3] & RP_PKT_FLAGS_RESPONSE)

            # 2) Write & read back 4 KiB, 64 KiB, and sustained 128 KiB bursts
            #    (exercising rx_pool reuse and idle decay after small packets).
            pid = 5200
            for sz in sizes:
                data = patterns[sz]
                iters = 8 if sz == 128 * 1024 else 1
                for _ in range(iters):
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, 0, 0, addr=base_addr, length=sz,
                        data=data,
                    ))
                    wrsp = _recv_pkt(conn)
                    self.assertIsNotNone(wrsp)
                    _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(wrsp[5])
                    self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
                    pid += 1

                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, pid, 0, 0, addr=base_addr, length=sz,
                ))
                rrsp = _recv_pkt(conn)
                self.assertIsNotNone(rrsp)
                _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rrsp[5])
                self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
                self.assertEqual(alen, sz)
                self.assertEqual(rdata, data)
                pid += 1

            # 64 small packets trigger rx_pool idle drain.
            drain_burst = b"".join(_pack_sync(5600 + i, 0, 0, 0) for i in range(64))
            conn.sendall(drain_burst)
            for i in range(64):
                rsp = _recv_pkt(conn)
                self.assertIsNotNone(rsp)
                self.assertEqual((rsp[0], rsp[2]), (RP_CMD_SYNC, 5600 + i))

            # 3) Large read spanning mapped RAM into unmapped space must fall back
            #    cleanly and return error + zeroed payload (not partial RAM bytes).
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, pid, 0, 0, addr=fault_addr, length=4096,
            ))
            frsp = _recv_pkt(conn)
            self.assertIsNotNone(frsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(frsp[5])
            self.assertNotEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, 4096)
            self.assertEqual(rdata, bytes(4096))
            done.set()

        self._run_with_qtest_and_peer(
            ["-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0"],
            qtest, peer,
        )

    def test_dma_legal_nonzero_width_and_invalid_width(self):
        """Legal power-of-2 busaccess width works; non-pow2 or incompatible width fails."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        mmio_base = 0xF0000000

        def qtest(qt):
            self.assertTrue(done.wait(timeout=6))

        def peer(conn):
            # 1) Legal width=4 on 8-byte MMIO write splits into two 4-byte beats.
            payload = struct.pack("<II", 0x11223344, 0x55667788)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6001, 0, 1, addr=mmio_base, length=8,
                stream_width=8, width=4, data=payload,
            ))
            beats = []
            dma_rsp = None
            while dma_rsp is None:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and not (flags & RP_PKT_FLAGS_RESPONSE) and dev == 0:
                    ts, attrs, addr, alen, width, sw, wdata, _ = _unpack_busaccess_ext(body)
                    beats.append((addr, alen, wdata))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        ts=ts, width=width,
                    ))
                elif cmd == RP_CMD_WRITE and (flags & RP_PKT_FLAGS_RESPONSE) and pid == 6001:
                    dma_rsp = pkt
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(dma_rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(beats, [
                (0x0, 4, struct.pack("<I", 0x11223344)),
                (0x4, 4, struct.pack("<I", 0x55667788)),
            ])

            # 2) Legal width=4 RAM write & read succeed.
            ram_data = bytes(range(16))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6002, 0, 1, addr=0x180000, length=16,
                stream_width=16, width=4, data=ram_data,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 6003, 0, 1, addr=0x180000, length=16,
                stream_width=16, width=4,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, ram_data)

            # 2a) Cross-page small RAM write & read with width=8 (single-pass direct RAM).
            xpage = bytes(((i * 19 + 3) & 0xff) for i in range(64))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6013, 0, 1, addr=0x180fe0, length=len(xpage),
                stream_width=len(xpage), width=8, data=xpage,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 6014, 0, 1, addr=0x180fe0, length=len(xpage),
                stream_width=len(xpage), width=8,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, xpage)

            # 2b) Large (64 KiB) Guest RAM write & zero-copy read with legal
            #     non-zero AXI beat width=16 take the direct-RAM fast path.
            big_ram = bytes(((i * 41 + 9) & 0xff) for i in range(65536))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6007, 0, 1, addr=0x200000, length=len(big_ram),
                stream_width=len(big_ram), width=16, data=big_ram,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 6008, 0, 1, addr=0x200000, length=len(big_ram),
                stream_width=len(big_ram), width=16,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, len(big_ram))
            self.assertEqual(rdata, big_ram)

            # 3) Legal streaming width=2, stream_width=4, len=8 succeeds.
            stream_data = b"\x01\x02\x03\x04\xaa\xbb\xcc\xdd"
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6004, 0, 1, addr=0x180020, length=8,
                stream_width=4, width=2, data=stream_data,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)

            # 3b) Narrow incremental transfer (len=4, sw=4, width=8) and
            #     unaligned-length incremental transfer (len=6, sw=6, width=4)
            #     must succeed on both RAM and MMIO.
            narrow = b"\x12\x34\x56\x78"
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6009, 0, 1, addr=0x180040, length=4,
                stream_width=4, width=8, data=narrow,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 6010, 0, 1, addr=0x180040, length=4,
                stream_width=4, width=8,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, narrow)

            unaligned = b"\xa1\xa2\xa3\xa4\xb5\xb6"
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 6011, 0, 1, addr=mmio_base + 0x10, length=6,
                stream_width=6, width=4, data=unaligned,
            ))
            beats = []
            dma_rsp = None
            while dma_rsp is None:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_WRITE and not (flags & RP_PKT_FLAGS_RESPONSE) and dev == 0:
                    ts, attrs, addr, alen, width, sw, wdata, _ = _unpack_busaccess_ext(body)
                    beats.append((addr, alen, wdata))
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        ts=ts, width=width,
                    ))
                elif cmd == RP_CMD_WRITE and (flags & RP_PKT_FLAGS_RESPONSE) and pid == 6011:
                    dma_rsp = pkt
            self.assertEqual((_unpack_busaccess_ext(dma_rsp[5])[1] >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(beats, [
                (0x10, 4, b"\xa1\xa2\xa3\xa4"),
                (0x14, 2, b"\xb5\xb6"),
            ])

            # 4) Invalid width=3 (non-pow2), streaming width=8 with stream_width=4
            #    (sw < len and sw % width != 0), and stream_width=0 fail.
            for pid, w, sw, alen in ((6005, 3, 4, 4), (6006, 8, 4, 8), (6012, 4, 0, 4)):
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_WRITE, pid, 0, 1, addr=0x180000, length=alen,
                    stream_width=sw, width=w, data=bytes(range(alen)),
                ))
                rsp = _recv_pkt(conn)
                _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
                self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)

            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                           "map-num=1,map-offset=0xf0000000,map-size=0x1000,relative=true",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
            ],
            qtest, peer,
        )

    def test_posted_writes_memory_master_and_pci_bar(self):
        """posted-writes marks MMIO writes posted while keeping IO/config non-posted."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-pci-device")

        done = threading.Event()
        mm_base = 0xF0000000
        io_base = 0xC000
        mem_bar_base = 0xE0000000

        def qtest(qt):
            # 64 back-to-back posted writes exceed RP_MAX_OUTSTANDING_TRANSACTIONS (32).
            for i in range(64):
                qt.writel(mm_base + 0x10, 0xA0000000 + i)
            self.assertEqual(qt.readl(mm_base + 0x10), 0x12345678)

            # Configure PCI device (00:04.0): BAR0 = IO, BAR1 = MMIO.
            qt.pci_cfg_writel(0, 4, 0, 0x10, io_base)
            qt.pci_cfg_writel(0, 4, 0, 0x14, mem_bar_base)
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0003)

            qt.writel(mem_bar_base + 0x20, 0xCAFEBABE)
            qt.outl(io_base + 0x04, 0x55AA55AA)
            self.assertTrue(done.wait(timeout=6))

        def peer(conn):
            mm_writes = []
            seen_io = False
            seen_mmio = False
            seen_cfg = False
            while not (seen_io and seen_mmio and seen_cfg):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                ts, attrs, addr, alen, width, sw, wdata, _ = _unpack_busaccess_ext(body)
                if dev == 0 and cmd == RP_CMD_WRITE:
                    self.assertTrue(flags & RP_PKT_FLAGS_POSTED)
                    mm_writes.append(struct.unpack("<I", wdata)[0])
                    if len(mm_writes) == 1:
                        # Optional response echoing RP_PKT_FLAGS_POSTED must be ignored.
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_WRITE, pid,
                            RP_PKT_FLAGS_RESPONSE | RP_PKT_FLAGS_POSTED, dev,
                            addr, alen, stream_width=sw, attrs=attrs,
                            ts=ts, width=width,
                        ))
                elif dev == 0 and cmd == RP_CMD_READ:
                    self.assertFalse(flags & RP_PKT_FLAGS_POSTED)
                    self.assertEqual(len(mm_writes), 64)
                    self.assertEqual(mm_writes[0], 0xA0000000)
                    self.assertEqual(mm_writes[-1], 0xA000003F)
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        data=struct.pack("<I", 0x12345678), ts=ts, width=width,
                    ))
                elif dev == 10 + RP_PCI_DEV_BAR_BASE + 1 and cmd == RP_CMD_WRITE:
                    self.assertTrue(flags & RP_PKT_FLAGS_POSTED)
                    self.assertFalse(attrs & RP_BUS_ATTR_IO_ACCESS)
                    seen_mmio = True
                elif dev == 10 + RP_PCI_DEV_BAR_BASE + 0 and cmd == RP_CMD_WRITE:
                    self.assertFalse(flags & RP_PKT_FLAGS_POSTED)
                    self.assertTrue(attrs & RP_BUS_ATTR_IO_ACCESS)
                    seen_io = True
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        ts=ts, width=width,
                    ))
                elif dev == 10 + RP_PCI_DEV_CONFIG and cmd == RP_CMD_WRITE:
                    self.assertFalse(flags & RP_PKT_FLAGS_POSTED)
                    if addr == 0x04:
                        seen_cfg = True
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_WRITE, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        ts=ts, width=width,
                    ))
                else:
                    self.fail(f"Unexpected packet cmd={cmd} dev={dev} addr=0x{addr:x}")
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                           "map-num=1,map-offset=0xf0000000,map-size=0x1000,"
                           "relative=true,posted-writes=on",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,rp-chan0=10,"
                           "addr=0x4,nr-io-bars=1,nr-mm-bars=1,"
                           "bar-size0=0x100,bar-size1=0x1000,"
                           "snoop-config=on,posted-writes=on",
            ],
            qtest, peer,
        )

    def test_posted_writes_burst_with_peer_dma_no_deadlock(self):
        """Sustained BQL posted-write burst (> socket buffer) must still pump peer DMA reads."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()
        mm_base = 0xF0000000
        # 64 KiB MMIO memset issues 8,192 x 8-byte posted writes (~600 KiB of RP
        # packets > Linux socket buffer) inside a single BQL-holding call.
        burst_bytes = 64 * 1024
        expected_writes = burst_bytes // 8
        dma_len = 64 * 1024
        dma_pattern = b"\xa5" * dma_len

        def qtest(qt):
            # Pre-populate guest RAM that peer will DMA-read mid-burst.
            qt.cmd(f"memset 0x200000 0x{dma_len:x} 0xa5")
            # Single continuous BQL-holding posted-write flood!
            qt.cmd(f"memset 0x{mm_base:x} 0x{burst_bytes:x} 0x5a")
            self.assertTrue(done.wait(timeout=8))

        def peer(conn):
            seen_writes = 0
            dma_sent = False
            dma_rsp_ok = False
            while seen_writes < expected_writes or not dma_rsp_ok:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if dev == 0 and cmd == RP_CMD_WRITE:
                    self.assertTrue(flags & RP_PKT_FLAGS_POSTED)
                    seen_writes += 1
                    # Trigger a large DMA Read right at the start of the burst
                    # while QEMU holds BQL and floods posted writes.
                    if not dma_sent and seen_writes == 16:
                        dma_sent = True
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_READ, 8101, 0, 1,
                            addr=0x200000, length=dma_len,
                        ))
                elif dev == 1 and cmd == RP_CMD_READ and (flags & RP_PKT_FLAGS_RESPONSE):
                    self.assertEqual(pid, 8101)
                    _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(body)
                    self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
                    self.assertEqual(alen, dma_len)
                    self.assertEqual(rdata, dma_pattern)
                    dma_rsp_ok = True
                else:
                    self.fail(f"Unexpected packet cmd={cmd} dev={dev} flags={flags}")
            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                           "map-num=1,map-offset=0xf0000000,map-size=0x10000,"
                           "relative=true,posted-writes=on",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
            ],
            qtest, peer,
        )

    def test_no_unused_remote_port_dev_qom_properties(self):
        """remote-port must not eagerly register 1024 unused remote-port-dev* properties."""
        self.require_device("remote-port")
        sock_path = self._sock_path(f"rp-qomlist-{time.monotonic_ns()}.sock")
        qmp_path = self._sock_path(f"qmp-qomlist-{time.monotonic_ns()}.sock")
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults", "-S",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={sock_path},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qmp = None
        try:
            for _ in range(50):
                if os.path.exists(qmp_path):
                    break
                time.sleep(0.05)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(4)
            qmp.connect(qmp_path)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qom-list","arguments":{"path":"/machine/peripheral/rp0"}}\n')
            buf = b""
            while b'"return"' not in buf:
                chunk = qmp.recv(65536)
                self.assertTrue(chunk)
                buf += chunk
            props = [item["name"] for item in json.loads(buf.decode())["return"]]
            rp_dev_props = [p for p in props if p.startswith("remote-port-dev")]
            self.assertEqual(rp_dev_props, [])
        finally:
            if qmp is not None:
                qmp.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for p in (sock_path, qmp_path):
                if os.path.exists(p):
                    os.unlink(p)

    def test_disconnect_shrinks_queued_oversized_rx_pkts(self):
        """Disconnect/reconnect must shrink oversized rx_queue buffers not yet consumed."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        def get_rss_kb(pid):
            with open(f"/proc/{pid}/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
            return 0

        rp_sock = self._sock_path(f"rp-rss-shrink-{time.monotonic_ns()}.sock")
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        c1 = c2 = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(rp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(5)
            c1.connect(rp_sock)
            self.assertEqual(_recv_pkt(c1)[0], RP_CMD_HELLO)
            _send_hello(c1)
            time.sleep(0.1)
            rss_before = get_rss_kb(proc.pid)

            # Queue 2 x 16 MiB packets immediately followed by an oversized header
            # that triggers disconnect before rp_process() drains rx_queue.
            big = b"\xaa" * (16 * 1024 * 1024)
            p1 = _pack_busaccess_ext(
                RP_CMD_WRITE, 10, 0, 999, addr=0, length=len(big),
                stream_width=len(big), data=big,
            )
            p2 = _pack_busaccess_ext(
                RP_CMD_WRITE, 11, 0, 999, addr=0, length=len(big),
                stream_width=len(big), data=big,
            )
            bad_hdr = struct.pack(">5I", RP_CMD_WRITE, 0x7fffffff, 12, 0, 999)
            c1.sendall(p1 + p2 + bad_hdr)
            time.sleep(0.3)
            c1.close()
            c1 = None
            time.sleep(0.2)

            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(5)
            c2.connect(rp_sock)
            self.assertEqual(_recv_pkt(c2)[0], RP_CMD_HELLO)
            _send_hello(c2)
            time.sleep(0.2)
            rss_after = get_rss_kb(proc.pid)
            self.assertLess(
                rss_after - rss_before, 8192,
                f"Oversized rx_queue buffers not shrunk on disconnect: "
                f"before={rss_before} KiB after={rss_after} KiB",
            )
        finally:
            for s in (c1, c2):
                if s is not None:
                    s.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)

    def _run_async_sync_barrier_qmp_test(self, extra_qemu_args):
        """Async sync_timer_hit must keep QMP responsive AND freeze virtual clock."""
        self.require_device("remote-port")

        rp_sock = self._sock_path(f"rp-asyncsync-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"qmp-asyncsync-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)

        hold_next_sync = threading.Event()
        sync_held = threading.Event()
        release_sync = threading.Event()
        next_sync_seen = threading.Event()
        stop_peer = threading.Event()
        peer_errors = []
        sync_ts = []

        def peer_thread():
            conn = None
            held_once = False
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)
                while not stop_peer.is_set():
                    pkt = _recv_pkt(conn)
                    if pkt is None:
                        break
                    cmd, _, pid, flags, dev, body = pkt
                    if cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                        (ts,) = struct.unpack(">Q", body[:8])
                        if hold_next_sync.is_set():
                            sync_ts.append(ts)
                            sync_held.set()
                            release_sync.wait(timeout=5)
                            hold_next_sync.clear()
                            held_once = True
                        elif held_once and not next_sync_seen.is_set():
                            sync_ts.append(ts)
                            next_sync_seen.set()
                        conn.sendall(struct.pack(
                            ">5I", RP_CMD_SYNC, len(body), pid,
                            RP_PKT_FLAGS_RESPONSE, dev,
                        ) + body)
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            *extra_qemu_args,
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=10000000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qmp = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(qmp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(5)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            hold_next_sync.set()
            self.assertTrue(sync_held.wait(timeout=5))
            time.sleep(0.05)

            # Peer holds RP_CMD_SYNC for 0.6s; QMP must still respond promptly.
            timer = threading.Timer(0.6, release_sync.set)
            timer.start()
            t0 = time.monotonic()
            qmp.sendall(b'{"execute":"query-status"}\n')
            resp = qmp.recv(4096)
            dt = time.monotonic() - t0
            self.assertIn(b'"running"', resp)
            self.assertLess(dt, 0.25, f"QMP blocked for {dt:.3f}s during sync")

            # After peer replies, async completion must resume vCPUs/clock and
            # re-arm the next sync without 0.6s of virtual clock drift.
            self.assertTrue(next_sync_seen.wait(timeout=5))
            self.assertEqual(peer_errors, [])
            self.assertEqual(len(sync_ts), 2)
            drift_ns = sync_ts[1] - sync_ts[0]
            self.assertLess(
                drift_ns, 150_000_000,
                f"Virtual clock drifted {drift_ns / 1e6:.1f}ms during 600ms sync barrier",
            )
        finally:
            stop_peer.set()
            release_sync.set()
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_async_sync_does_not_block_main_loop_qmp(self):
        """Async sync_timer_hit under TCG must keep QMP responsive and bound clock drift."""
        self._run_async_sync_barrier_qmp_test([])

    def test_icount_async_sync_does_not_block_main_loop_qmp(self):
        """Async sync_timer_hit under -icount must keep QMP responsive and bound clock drift."""
        self._run_async_sync_barrier_qmp_test(["-icount", "shift=0,sleep=off"])

    def test_icount_sleep_async_sync_does_not_block_main_loop_qmp(self):
        """Async sync_timer_hit under -icount sleep=on must freeze virtual clock and not warp."""
        self._run_async_sync_barrier_qmp_test(["-icount", "shift=0,sleep=on"])

    def test_icount_auto_async_sync_does_not_block_main_loop_qmp(self):
        """Async sync_timer_hit under -icount shift=auto must freeze virtual clock without adjusting shift."""
        self._run_async_sync_barrier_qmp_test(["-icount", "shift=auto,sleep=on"])

    def test_async_sync_stop_cont_keeps_vcpus_paused(self):
        """QMP stop/cont during an in-flight async sync must not let vCPUs advance past the barrier."""
        self.require_device("remote-port")

        rp_sock = tempfile.mktemp(prefix="rp_stop_cont_", suffix=".sock")
        qmp_sock = tempfile.mktemp(prefix="rp_stop_cont_qmp_", suffix=".sock")
        hold_next_sync = threading.Event()
        sync_held = threading.Event()
        release_sync = threading.Event()
        next_sync_seen = threading.Event()
        stop_peer = threading.Event()
        peer_errors = []
        sync_ts = []

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                _recv_pkt(conn)
                _send_hello(conn)

                held_once = False
                while not stop_peer.is_set():
                    try:
                        pkt = _recv_pkt(conn)
                    except (socket.timeout, EOFError, ConnectionError, OSError):
                        break
                    if pkt is None:
                        break
                    cmd, _, pid, flags, dev, body = pkt
                    if cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                        (ts,) = struct.unpack(">Q", body[:8])
                        if hold_next_sync.is_set():
                            sync_ts.append(ts)
                            sync_held.set()
                            release_sync.wait(timeout=5)
                            hold_next_sync.clear()
                            held_once = True
                        elif held_once and not next_sync_seen.is_set():
                            sync_ts.append(ts)
                            next_sync_seen.set()
                        conn.sendall(struct.pack(
                            ">5I", RP_CMD_SYNC, len(body), pid,
                            RP_PKT_FLAGS_RESPONSE, dev,
                        ) + body)
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", "shift=0,sleep=off",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=10000000",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qmp = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(qmp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(5)
            qmp.connect(qmp_sock)
            qmp_f = qmp.makefile("rwb", buffering=0)

            def qmp_cmd(payload):
                qmp_f.write((json.dumps(payload) + "\n").encode())
                while True:
                    line = qmp_f.readline()
                    if not line:
                        raise EOFError("QMP closed")
                    obj = json.loads(line)
                    if "return" in obj or "error" in obj:
                        return obj

            qmp_f.readline()  # greeting
            qmp_cmd({"execute": "qmp_capabilities"})

            hold_next_sync.set()
            self.assertTrue(sync_held.wait(timeout=5))
            time.sleep(0.05)

            regs_before = qmp_cmd({
                "execute": "human-monitor-command",
                "arguments": {"command-line": "info registers"},
            })["return"]

            for _ in range(10):
                qmp_cmd({"execute": "stop"})
                qmp_cmd({"execute": "cont"})
                time.sleep(0.01)

            regs_after = qmp_cmd({
                "execute": "human-monitor-command",
                "arguments": {"command-line": "info registers"},
            })["return"]
            self.assertEqual(
                regs_after, regs_before,
                "vCPU state advanced during QMP stop/cont while async sync barrier was held",
            )

            release_sync.set()
            self.assertTrue(next_sync_seen.wait(timeout=5))
            self.assertEqual(peer_errors, [])
            self.assertEqual(len(sync_ts), 2)
        finally:
            stop_peer.set()
            release_sync.set()
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            for path in (rp_sock, qmp_sock):
                if os.path.exists(path):
                    os.unlink(path)

    def test_lazy_sync_timer_deferred_by_mmio(self):
        """Non-posted MMIO at t=50000 must lazily defer sync timer to t=150000."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        done = threading.Event()
        sync_timestamps = []

        def qtest(qt):
            # Step halfway through quantum (100000 ns) and perform MMIO read.
            qt.cmd("clock_step 50000")
            self.assertEqual(qt.readl(0xF0000000), 0xBEEF0001)
            # At t=100000 the initial timer wakes, sees last_sync_ns=50000,
            # and re-arms lazily to 150000 without sending RP_CMD_SYNC.
            qt.cmd("clock_step 50000")
            # At t=150000 RP_CMD_SYNC fires.
            qt.cmd("clock_step 50000")
            self.assertTrue(done.wait(timeout=6))

        def peer(conn):
            while len(sync_timestamps) < 1:
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ:
                    ts, attrs, addr, alen, width, sw, _, _ = _unpack_busaccess_ext(body)
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, stream_width=sw, attrs=attrs,
                        data=struct.pack("<I", 0xBEEF0001), ts=ts, width=width,
                    ))
                elif cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                    (ts,) = struct.unpack(">Q", body[:8])
                    sync_timestamps.append(ts)
                    conn.sendall(_pack_sync(pid, RP_PKT_FLAGS_RESPONSE, dev, ts))
            self.assertEqual(sync_timestamps[0], 150000)
            done.set()

        # Run with sync=on,sync-quantum=100000 on remote-port.
        rp_sock = self._sock_path(f"rp-lazysync-{time.monotonic_ns()}.sock")
        qt_sock = self._sock_path(f"qt-lazysync-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qt_sock)
        qt_srv.listen(1)
        errors = []
        hello_done = threading.Event()
        shutdown_ev = threading.Event()

        def peer_thread():
            conn = None
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(4)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)
                hello_done.set()
                peer(conn)
                shutdown_ev.wait(timeout=4)
            except Exception as exc:
                errors.append(("peer", exc))
                hello_done.set()
                done.set()
            finally:
                if conn:
                    conn.close()
                rp_srv.close()
                if os.path.exists(rp_sock):
                    os.unlink(rp_sock)

        def qtest_thread():
            conn = None
            qt = None
            try:
                qt_srv.settimeout(5)
                conn, _ = qt_srv.accept()
                conn.settimeout(4)
                self.assertTrue(hello_done.wait(timeout=4))
                qt = _QTestClient(conn)
                qtest(qt)
            except Exception as exc:
                errors.append(("qtest", exc))
            finally:
                if qt:
                    qt._f.close()
                if conn:
                    conn.close()
                qt_srv.close()
                if os.path.exists(qt_sock):
                    os.unlink(qt_sock)

        t_peer = threading.Thread(target=peer_thread)
        t_qt = threading.Thread(target=qtest_thread)
        t_peer.start()
        t_qt.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-qtest", f"unix:{qt_sock}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=on,sync-quantum=100000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                       "map-num=1,map-offset=0xf0000000,map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            t_qt.join(timeout=8)
            self.assertEqual(errors, [])
            self.assertEqual(sync_timestamps, [150000])
        finally:
            shutdown_ev.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)

    def test_rx_queue_large_dma_write_and_reconnect_clears_rx_buf(self):
        """1 MiB DMA writes bypass rx_buf and shrink cleanly; reconnect clears stale rx_buf."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = self._sock_path(f"rp-bigrx-{time.monotonic_ns()}.sock")
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,exit-on-disconnect=false",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=0",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        c1 = c2 = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(rp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)

            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.settimeout(5)
            c1.connect(rp_sock)
            hello1 = _recv_pkt(c1)
            self.assertIsNotNone(hello1)
            self.assertEqual(hello1[0], RP_CMD_HELLO)
            _send_hello(c1)

            # 1 MiB DMA write exercises direct-read bypass in rp_recv() and
            # rp_dpkt_shrink() in rp_process().
            big = bytes(((i * 31 + 7) & 0xff) for i in range(1024 * 1024))
            c1.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7001, 0, 0, addr=0x300000, length=len(big),
                data=big,
            ))
            wrsp = _recv_pkt(c1)
            self.assertIsNotNone(wrsp)
            self.assertEqual((_unpack_busaccess_ext(wrsp[5])[1] >> 8) & 0xf, RP_RESP_OK)

            c1.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 7002, 0, 0, addr=0x300000, length=len(big),
            ))
            rrsp = _recv_pkt(c1)
            self.assertIsNotNone(rrsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rrsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, len(big))
            self.assertEqual(rdata, big)

            # Send a valid SYNC immediately followed by a truncated partial header
            # to leave stale bytes inside rx_buf before disconnecting.
            c1.sendall(_pack_sync(7003, 0, 0, 0) + b"\xde\xad\xbe\xef\x01\x02\x03")
            srsp = _recv_pkt(c1)
            self.assertIsNotNone(srsp)
            self.assertEqual((srsp[0], srsp[2]), (RP_CMD_SYNC, 7003))
            c1.close()
            c1 = None

            # Reconnect and verify clean HELLO framing with no stale rx_buf bytes.
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(5)
            deadline = time.monotonic() + 5
            while True:
                try:
                    c2.connect(rp_sock)
                    break
                except OSError:
                    if time.monotonic() >= deadline or proc.poll() is not None:
                        raise
                    time.sleep(0.02)
            hello2 = _recv_pkt(c2)
            self.assertIsNotNone(hello2)
            self.assertEqual(hello2[0], RP_CMD_HELLO)
            _send_hello(c2)
            c2.sendall(_pack_sync(7004, 0, 0, 0))
            srsp2 = _recv_pkt(c2)
            self.assertIsNotNone(srsp2)
            self.assertEqual((srsp2[0], srsp2[2]), (RP_CMD_SYNC, 7004))

            # Large RP_CMD_READ to unregistered channel (dev=99) must return
            # zero-filled RP_RESP_ADDR_ERROR via rp_writev without heap alloc.
            for pid, err_len in ((7005, 4096), (7006, 256 * 1024)):
                c2.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, pid, 0, 99, addr=0x400000, length=err_len,
                ))
                ersp = _recv_pkt(c2)
                self.assertIsNotNone(ersp)
                self.assertEqual((ersp[0], ersp[2]), (RP_CMD_READ, pid))
                _, eattrs, _, ealen, _, _, edata, _ = _unpack_busaccess_ext(ersp[5])
                self.assertEqual((eattrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)
                self.assertEqual(ealen, err_len)
                self.assertEqual(edata, bytes(err_len))
        finally:
            for s in (c1, c2):
                if s is not None:
                    s.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)


    def test_rr_record_writev_dma_read(self):
        """Multi-iovec qemu_chr_writev() under rr=record must coalesce cleanly."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        tag = time.monotonic_ns()
        rp_sock = self._sock_path(f"rp-rrwv-{tag}.sock")
        rr_file = self._sock_path(f"rp-rrwv-{tag}.bin")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-icount", f"shift=0,rr=record,rrfile={rr_file}",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=false",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        conn = None
        try:
            rp_srv.settimeout(5)
            conn, _ = rp_srv.accept()
            conn.settimeout(5)
            hello = _recv_pkt(conn)
            self.assertIsNotNone(hello)
            self.assertEqual(hello[0], RP_CMD_HELLO)
            _send_hello(conn)

            payload = bytes(((i * 37 + 5) & 0xff) for i in range(4096))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7201, 0, 1, addr=0x180000, length=len(payload),
                stream_width=len(payload), data=payload,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf,
                             RP_RESP_OK)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 7202, 0, 1, addr=0x180000, length=len(payload),
                stream_width=len(payload),
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, len(payload))
            self.assertEqual(rdata, payload)
        finally:
            if conn is not None:
                conn.close()
            rp_srv.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            for p in (rp_sock, rr_file):
                if os.path.exists(p):
                    os.unlink(p)


    def test_partial_write_bidirectional_backpressure_no_deadlock(self):
        """Partial write on large DMA response must not deadlock under bidirectional backpressure."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        memset_done = threading.Event()
        done = threading.Event()
        dma_read_len = 64 * 1024
        num_reads = 16
        # > 1024 slots of rx_queue + enough bytes to fill peer->QEMU socket buffer
        num_posted_writes = 1150
        posted_write_len = 1024

        def qtest(qt):
            qt.cmd(f"memset 0x200000 0x{dma_read_len:x} 0x5c")
            memset_done.set()
            self.assertTrue(done.wait(timeout=8))

        def peer(conn):
            self.assertTrue(memset_done.wait(timeout=4))
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
            # Build a single burst: large DMA reads (producing >1 MiB of responses)
            # followed by >1024 posted DMA writes (filling rx_queue + peer->QEMU buffer).
            chunks = []
            for i in range(num_reads):
                chunks.append(_pack_busaccess_ext(
                    RP_CMD_READ, 9100 + i, 0, 1,
                    addr=0x200000, length=dma_read_len,
                    stream_width=dma_read_len,
                ))
            wdata = b"\x33" * posted_write_len
            for i in range(num_posted_writes):
                chunks.append(_pack_busaccess_ext(
                    RP_CMD_WRITE, 10000 + i, RP_PKT_FLAGS_POSTED, 1,
                    addr=0x300000, length=posted_write_len,
                    stream_width=posted_write_len, data=wdata,
                ))
            burst = b"".join(chunks)

            # Send entire burst before reading any response; must not deadlock!
            conn.settimeout(4.0)
            conn.sendall(burst)
            conn.settimeout(10.0)

            expected = b"\x5c" * dma_read_len
            for i in range(num_reads):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                self.assertEqual(cmd, RP_CMD_READ)
                self.assertEqual(dev, 1)
                self.assertEqual(pid, 9100 + i)
                self.assertTrue(flags & RP_PKT_FLAGS_RESPONSE)
                _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(body)
                self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
                self.assertEqual(alen, dma_read_len)
                self.assertEqual(rdata, expected)

            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
            ],
            qtest, peer,
        )


    def test_pending_tx_overflow_disconnects_stalled_peer(self):
        """A stalled peer triggering >RP_PENDING_TX_MAX_BYTES of queued TX must be disconnected."""
        self.require_device("remote-port")

        rp_sock = self._sock_path(f"rp-txcap-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        disconnected = threading.Event()
        stop_peer = threading.Event()
        peer_errors = []

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Send three 50 MiB read requests to an unregistered channel (dev=99)
                # without reading responses. Each request is only 64 bytes on the wire
                # but generates a 50 MiB zero-filled error response (150 MiB total >
                # 128 MiB RP_PENDING_TX_MAX_BYTES cap).
                req_len = 50 * 1024 * 1024
                for i in range(3):
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, 9400 + i, 0, 99,
                        addr=0x0, length=req_len, stream_width=req_len,
                    ))

                # Wait briefly for QEMU to process the 3 requests and disconnect.
                time.sleep(0.5)
                # Drain whatever QEMU wrote before closing; expect EOF (disconnect).
                conn.settimeout(2.0)
                while not stop_peer.is_set():
                    try:
                        chunk = conn.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        disconnected.set()
                        break
            except (BrokenPipeError, ConnectionResetError):
                disconnected.set()
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=off",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(
                disconnected.wait(timeout=5.0),
                "Stalled peer was not disconnected after exceeding pending_tx cap",
            )
            self.assertEqual(peer_errors, [])
        finally:
            stop_peer.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)


    def test_write_backoff_preserves_tx_fifo_order(self):
        """A BQL rp_write() hitting pending_tx backpressure must stay ahead of re-entrant RX-triggered TX packets."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-txfifo-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"rp-txfifo-qmp-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        backpressure_ready = threading.Event()
        mmio_started = threading.Event()
        peer_errors = []
        tx_order = []

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # 1) Queue a 4 MiB error response (id=9600) into QEMU pending_tx.
                req_len = 4 * 1024 * 1024
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9600, 0, 99,
                    addr=0x0, length=req_len, stream_width=req_len,
                ))
                time.sleep(0.15)
                backpressure_ready.set()

                # 2) Wait until BQL MMIO read has started and hit pending_tx backpressure.
                self.assertTrue(mmio_started.wait(timeout=5.0))
                time.sleep(0.15)

                # 3) Send a newer peer request (id=9601) that triggers an RX-context TX.
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9601, 0, 99,
                    addr=0x0, length=4, stream_width=4,
                ))
                time.sleep(0.15)

                # 4) Drain packets; MMIO read must arrive before id=9601 error response.
                for _ in range(3):
                    pkt = _recv_pkt(conn)
                    self.assertIsNotNone(pkt)
                    cmd, _, pid, flags, dev, body = pkt
                    tx_order.append((cmd, pid, flags, dev))
                    if cmd == RP_CMD_READ and dev == 0 and not (flags & RP_PKT_FLAGS_RESPONSE):
                        ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE,
                            dev, addr, alen, ts=ts,
                            data=struct.pack("<I", 0xdeadbeef),
                        ))
            except Exception as exc:
                peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=off",
            "-device", "remote-port-memory-master,id=mm0,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xfe000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qmp_resp = []

        def qmp_mmio_thread():
            q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                q.settimeout(5)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        q.connect(qmp_sock)
                        break
                    except OSError:
                        time.sleep(0.02)
                q.recv(4096)
                q.sendall(b'{"execute":"qmp_capabilities"}\n')
                q.recv(4096)
                self.assertTrue(backpressure_ready.wait(timeout=5.0))
                mmio_started.set()
                q.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1wx 0xfe000000"}}\n'
                )
                qmp_resp.append(q.recv(4096).decode("utf-8", errors="replace"))
            finally:
                q.close()

        try:
            t_qmp = threading.Thread(target=qmp_mmio_thread, daemon=True)
            t_qmp.start()
            t_qmp.join(timeout=6.0)
            t_peer.join(timeout=6.0)
            self.assertEqual(peer_errors, [])
            self.assertEqual(len(tx_order), 3, tx_order)
            self.assertEqual(tx_order[0][1], 9600)
            self.assertEqual(tx_order[1][3], 0)
            self.assertEqual(tx_order[2][1], 9601)
            self.assertTrue(qmp_resp and "0xdeadbeef" in qmp_resp[0], qmp_resp)
        finally:
            backpressure_ready.set()
            mmio_started.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_pending_tx_backpressure_main_loop_does_not_busy_spin(self):
        """Sustained pending_tx backpressure on an idle main loop must back off via timer instead of busy-spinning."""
        self.require_device("remote-port")

        rp_sock = self._sock_path(f"rp-evspin-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        backpressure_ready = threading.Event()
        drain_now = threading.Event()
        peer_errors = []

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                req_len = 4 * 1024 * 1024
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9700, 0, 99,
                    addr=0x0, length=req_len, stream_width=req_len,
                ))
                time.sleep(0.1)
                backpressure_ready.set()

                self.assertTrue(drain_now.wait(timeout=5.0))
                resp = _recv_pkt(conn)
                self.assertIsNotNone(resp)
                self.assertEqual(resp[0], RP_CMD_READ)
                self.assertEqual(resp[2], 9700)
            except Exception as exc:
                peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        def read_proc_cpu_sec(pid):
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
                parts = f.read().rsplit(")", 1)[1].split()
            utime = int(parts[11])
            stime = int(parts[12])
            return (utime + stime) / os.sysconf(os.sysconf_names["SC_CLK_TCK"])

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=off",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(backpressure_ready.wait(timeout=5.0))
            cpu0 = read_proc_cpu_sec(proc.pid)
            t0 = time.monotonic()
            time.sleep(0.4)
            cpu1 = read_proc_cpu_sec(proc.pid)
            t1 = time.monotonic()
            cpu_ratio = (cpu1 - cpu0) / max(t1 - t0, 1e-6)
            self.assertLess(
                cpu_ratio, 0.5,
                f"Main loop busy-spun under pending_tx backpressure "
                f"(cpu_ratio={cpu_ratio:.2f})",
            )
            drain_now.set()
            t_peer.join(timeout=5.0)
            self.assertEqual(peer_errors, [])
        finally:
            drain_now.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)


    def test_async_sync_pause_bh_concurrent_mmio_no_deadlock(self):
        """Completing async sync on a vCPU mid-MMIO must not deadlock pause_all_vcpus()."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        tag = time.monotonic_ns()
        rp_sock = self._sock_path(f"rp-pausedl-{tag}.sock")
        qmp_sock = self._sock_path(f"qmp-pausedl-{tag}.sock")
        bios_path = self._sock_path(f"bios-pausedl-{tag}.bin")

        # 64 KiB real-mode BIOS: each TB runs 200 x fsin (>100us) before
        # executing an MMIO read at 0xa0000, so sync_timer_hit() + pause_bh
        # enter pause_all_vcpus() while the vCPU is mid-TB and about to acquire
        # BQL for MMIO.
        bios = bytearray(65536)
        bios[0xfff0:0xfff5] = bytes([0xea, 0x00, 0x00, 0x00, 0xf0])
        code = bytearray()
        code += bytes([0xb8, 0x00, 0xa0, 0x8e, 0xd8])  # mov ax, 0xa000; mov ds, ax
        code += bytes([0xd9, 0xe8])                    # fld1
        outer_off = len(code)
        code += bytes([0xd9, 0xfe] * 200)              # 200 x fsin in one TB
        code += bytes([0xa0, 0x00, 0x00])              # mov al, [0]
        rel = outer_off - (len(code) + 3)
        code += struct.pack("<Bh", 0xe9, rel)          # jmp near outer
        bios[0x0000:len(code)] = code
        with open(bios_path, "wb") as f:
            f.write(bios)

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)

        stop_peer = threading.Event()
        interleaved_ev = threading.Event()
        peer_errors = []
        stats = {"interleaved": 0, "dma_rsps": 0}

        def peer_thread():
            conn = None
            dma_id = 9000
            pending_sync = None
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(2)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                while not stop_peer.is_set():
                    try:
                        pkt = _recv_pkt(conn)
                    except socket.timeout:
                        if pending_sync is not None:
                            spid, sdev, sbody = pending_sync
                            pending_sync = None
                            conn.sendall(struct.pack(
                                ">5I", RP_CMD_SYNC, len(sbody), spid,
                                RP_PKT_FLAGS_RESPONSE, sdev,
                            ) + sbody)
                        continue
                    if pkt is None:
                        break
                    cmd, _, pid, flags, dev, body = pkt
                    if cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                        pending_sync = (pid, dev, body)
                        conn.settimeout(0.05)
                    elif cmd == RP_CMD_WRITE and (flags & RP_PKT_FLAGS_RESPONSE):
                        stats["dma_rsps"] += 1
                    elif cmd == RP_CMD_READ and not (flags & RP_PKT_FLAGS_RESPONSE):
                        ts, attrs, addr, alen, width, sw, _, _ = _unpack_busaccess_ext(body)
                        if pending_sync is not None:
                            spid, sdev, sbody = pending_sync
                            pending_sync = None
                            conn.settimeout(2)
                            # Reply to SYNC (sets async_done=true) followed by a
                            # peer DMA write to wake the vCPU's rp_dev_timed_wait_slot()
                            # so it runs rp_complete_async_sync() while holding BQL
                            # inside pause_all_vcpus().
                            dma_id += 1
                            conn.sendall(
                                struct.pack(
                                    ">5I", RP_CMD_SYNC, len(sbody), spid,
                                    RP_PKT_FLAGS_RESPONSE, sdev,
                                ) + sbody
                                + _pack_busaccess_ext(
                                    RP_CMD_WRITE, dma_id, 0, 1,
                                    addr=0x10000, length=4, stream_width=4,
                                    data=b"\x11\x22\x33\x44",
                                )
                            )
                            stats["interleaved"] += 1
                            if stats["interleaved"] >= 3:
                                interleaved_ev.set()
                            time.sleep(0.015)
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, stream_width=sw, attrs=attrs,
                            data=b"\x5a" * alen, ts=ts, width=width,
                        ))
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "pc", "-accel", "tcg", "-smp", "1",
            "-bios", bios_path,
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=50000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                       "map-num=1,map-offset=0xa0000,map-size=0x1000,relative=true",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        qmp = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(qmp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(2)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            self.assertTrue(
                interleaved_ev.wait(timeout=5),
                f"Did not observe interleaved sync+MMIO events: {stats}",
            )
            # Probe QMP repeatedly after interleaved completions; without the
            # rp_sync_pausing guard, the main loop deadlocks in pause_all_vcpus().
            for _ in range(5):
                qmp.sendall(b'{"execute":"query-status"}\n')
                resp = qmp.recv(4096)
                self.assertIn(b'"running"', resp)
                time.sleep(0.05)

            self.assertEqual(peer_errors, [])
            self.assertGreaterEqual(stats["dma_rsps"], 1)
        finally:
            stop_peer.set()
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            for p in (rp_sock, qmp_sock, bios_path):
                if os.path.exists(p):
                    os.unlink(p)


    def test_async_sync_completes_while_waiting_in_mmio_slot(self):
        """An async SYNC response arriving during rp_dev_timed_wait_slot() must wake the waiter and resume ticks."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        tag = time.monotonic_ns()
        rp_sock = self._sock_path(f"rp-asyncwake-{tag}.sock")
        qmp_sock = self._sock_path(f"qmp-asyncwake-{tag}.sock")

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)

        stop_peer = threading.Event()
        sync_held = threading.Event()
        peer_errors = []
        read_timestamps = []

        def peer_thread():
            conn = None
            pending_sync = None
            try:
                rp_srv.settimeout(5)
                conn, _ = rp_srv.accept()
                conn.settimeout(2)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                while not stop_peer.is_set() and len(read_timestamps) < 2:
                    pkt = _recv_pkt(conn)
                    if pkt is None:
                        break
                    cmd, _, pid, flags, dev, body = pkt
                    if cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                        if pending_sync is None and not read_timestamps:
                            pending_sync = (pid, dev, body)
                            sync_held.set()
                        else:
                            conn.sendall(struct.pack(
                                ">5I", RP_CMD_SYNC, len(body), pid,
                                RP_PKT_FLAGS_RESPONSE, dev,
                            ) + body)
                    elif cmd == RP_CMD_READ and not (flags & RP_PKT_FLAGS_RESPONSE):
                        ts, attrs, addr, alen, width, sw, _, _ = _unpack_busaccess_ext(body)
                        read_timestamps.append(ts)
                        if pending_sync is not None:
                            spid, sdev, sbody = pending_sync
                            pending_sync = None
                            # Reply ONLY to SYNC while QEMU is blocked inside
                            # rp_dev_timed_wait_slot() waiting for this READ.
                            conn.sendall(struct.pack(
                                ">5I", RP_CMD_SYNC, len(sbody), spid,
                                RP_PKT_FLAGS_RESPONSE, sdev,
                            ) + sbody)
                            # Hold the READ response for 120ms so that if
                            # async_done wakes rp_dev_timed_wait_slot(),
                            # cpu_enable_ticks() runs immediately and the
                            # virtual clock advances by ~120ms before the
                            # second READ is issued.
                            time.sleep(0.12)
                        conn.sendall(_pack_busaccess_ext(
                            RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                            addr, alen, stream_width=sw, attrs=attrs,
                            data=b"\x5a" * alen, ts=ts, width=width,
                        ))
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()

        proc = subprocess.Popen([
            self.qemu_bin, "-M", "pc", "-accel", "tcg", "-smp", "1",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=5000000",
            "-device", "remote-port-memory-master,rp-adaptor0=rp0,rp-chan0=0,"
                       "map-num=1,map-offset=0xa0000,map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        qmp = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(qmp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.settimeout(5)
            qmp.connect(qmp_sock)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)

            self.assertTrue(sync_held.wait(timeout=5), "Initial async SYNC never arrived")
            # Give sync_pause_bh a moment to complete pause_all_vcpus().
            time.sleep(0.02)

            def qmp_xp():
                qmp.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1xb 0xa0000"}}\n'
                )
                buf = b""
                while b"\n" not in buf:
                    chunk = qmp.recv(4096)
                    self.assertTrue(chunk)
                    buf += chunk

            qmp_xp()
            qmp_xp()

            t_peer.join(timeout=5)
            self.assertEqual(peer_errors, [])
            self.assertEqual(len(read_timestamps), 2)
            delta_ns = read_timestamps[1] - read_timestamps[0]
            self.assertGreaterEqual(
                delta_ns, 70_000_000,
                f"Virtual clock stayed paused while waiting in rp_dev_timed_wait_slot: "
                f"delta_ns={delta_ns}, timestamps={read_timestamps}",
            )
        finally:
            stop_peer.set()
            if qmp:
                qmp.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            t_peer.join(timeout=5)
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_async_sync_early_reply_during_backoff_no_spurious_pause(self):
        """sync_timer_hit must not pause vCPUs if async sync already completed during rp_say_sync backoff."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = self._sock_path(f"rp-earlysync-{time.monotonic_ns()}.sock")

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        next_sync_seen = threading.Event()
        stop_peer = threading.Event()
        peer_errors = []

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                # Shrink peer recv buffer so QEMU TX backs up reliably.
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                self.assertEqual(pkt[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Wait for sync #1 and reply normally.
                sync1 = None
                while sync1 is None:
                    p = _recv_pkt(conn)
                    self.assertIsNotNone(p)
                    if p[0] == RP_CMD_SYNC and not (p[3] & RP_PKT_FLAGS_RESPONSE):
                        sync1 = p
                _, _, id1, _, dev1, body1 = sync1
                conn.sendall(struct.pack(
                    ">5I", RP_CMD_SYNC, len(body1), id1,
                    RP_PKT_FLAGS_RESPONSE, dev1,
                ) + body1)

                # Flood QEMU TX with large DMA reads without reading responses
                # so rp_say_sync() for id1 + 1 hits EAGAIN and enters rp_write_backoff().
                for i in range(24):
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, 5000 + i, 0, 1,
                        addr=0x100000, length=65536, stream_width=65536,
                    ))

                # Give sync_timer_hit() time to fire (20ms quantum) and enter backoff.
                time.sleep(0.08)

                # Send an early sync response for id1 + 1 while rp_say_sync() is
                # still backed off; rp_write_backoff() -> rp_complete_async_sync()
                # completes the sync and resets async_done = false.
                id2 = id1 + 1
                conn.sendall(struct.pack(
                    ">5I", RP_CMD_SYNC, len(body1), id2,
                    RP_PKT_FLAGS_RESPONSE, dev1,
                ) + body1)
                time.sleep(0.05)

                # Now drain all queued responses and wait for a subsequent sync
                # with id > id2. If sync_timer_hit() spuriously paused vCPUs,
                # QEMU_CLOCK_VIRTUAL is frozen and no further sync will arrive.
                deadline = time.monotonic() + 2.0
                conn.settimeout(0.5)
                while time.monotonic() < deadline and not stop_peer.is_set():
                    try:
                        p = _recv_pkt(conn)
                    except socket.timeout:
                        continue
                    if p is None:
                        break
                    if p[0] == RP_CMD_SYNC and not (p[3] & RP_PKT_FLAGS_RESPONSE):
                        if p[2] > id2:
                            next_sync_seen.set()
                            conn.sendall(struct.pack(
                                ">5I", RP_CMD_SYNC, len(p[5]), p[2],
                                RP_PKT_FLAGS_RESPONSE, p[4],
                            ) + p[5])
                            break
            except Exception as exc:
                if not stop_peer.is_set():
                    peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,"
                       "sync=on,sync-quantum=20000000",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(
                next_sync_seen.wait(timeout=3.0),
                "Next sync never arrived: sync_timer_hit() spuriously paused vCPUs/clock",
            )
            self.assertEqual(peer_errors, [])
        finally:
            stop_peer.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)


    def test_wait_slot_pending_tx_backpressure_does_not_busy_spin(self):
        """Waiting in rp_dev_timed_wait_slot() with backpressured pending_tx must not busy-spin."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")

        rp_sock = self._sock_path(f"rp-waitspin-{time.monotonic_ns()}.sock")
        qmp_sock = self._sock_path(f"rp-waitspin-qmp-{time.monotonic_ns()}.sock")
        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        mmio_seen = threading.Event()
        backpressure_done = threading.Event()
        drain_now = threading.Event()
        peer_errors = []
        mmio_req_info = {}

        def peer_thread():
            conn = None
            try:
                conn, _ = rp_srv.accept()
                conn.settimeout(5)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                hello = _recv_pkt(conn)
                self.assertIsNotNone(hello)
                self.assertEqual(hello[0], RP_CMD_HELLO)
                _send_hello(conn)

                # Wait for MMIO read request so QEMU enters rp_dev_timed_wait_slot().
                req = _recv_pkt(conn)
                self.assertIsNotNone(req)
                cmd, _, pid, _, dev, body = req
                self.assertEqual(cmd, RP_CMD_READ)
                ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                mmio_req_info["pid"] = pid
                mmio_req_info["dev"] = dev
                mmio_req_info["addr"] = addr
                mmio_req_info["alen"] = alen
                mmio_req_info["ts"] = ts
                mmio_seen.set()

                # Queue a 4 MiB error response into QEMU pending_tx without draining.
                req_len = 4 * 1024 * 1024
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9500, 0, 99,
                    addr=0x0, length=req_len, stream_width=req_len,
                ))
                time.sleep(0.1)
                backpressure_done.set()

                # Wait until main test finishes measuring CPU, then drain and reply.
                self.assertTrue(drain_now.wait(timeout=5.0))
                err_resp = _recv_pkt(conn)
                self.assertIsNotNone(err_resp)
                self.assertEqual(err_resp[0], RP_CMD_READ)
                self.assertEqual(err_resp[2], 9500)

                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, mmio_req_info["pid"], RP_PKT_FLAGS_RESPONSE,
                    mmio_req_info["dev"], mmio_req_info["addr"],
                    mmio_req_info["alen"], ts=mmio_req_info["ts"],
                    data=struct.pack("<I", 0x12345678),
                ))
            except Exception as exc:
                peer_errors.append(exc)
            finally:
                if conn:
                    conn.close()
                rp_srv.close()

        def read_proc_cpu_sec(pid):
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
                parts = f.read().rsplit(")", 1)[1].split()
            utime = int(parts[11])
            stime = int(parts[12])
            return (utime + stime) / os.sysconf(os.sysconf_names["SC_CLK_TCK"])

        t_peer = threading.Thread(target=peer_thread, daemon=True)
        t_peer.start()
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "tcg",
            "-display", "none", "-nodefaults",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-chardev", f"socket,id=rpc,path={rp_sock}",
            "-device", "remote-port,id=rp0,chrdev-id=rpc,sync=off",
            "-device", "remote-port-memory-master,id=mm0,rp-adaptor0=rp0,"
                       "rp-chan0=0,map-num=1,map-offset=0xfe000000,"
                       "map-size=0x1000,relative=true",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qmp_resp = []

        def qmp_mmio_thread():
            q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                q.settimeout(5)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        q.connect(qmp_sock)
                        break
                    except OSError:
                        time.sleep(0.02)
                q.recv(4096)
                q.sendall(b'{"execute":"qmp_capabilities"}\n')
                q.recv(4096)
                q.sendall(
                    b'{"execute":"human-monitor-command",'
                    b'"arguments":{"command-line":"xp /1wx 0xfe000000"}}\n'
                )
                qmp_resp.append(q.recv(4096).decode("utf-8", errors="replace"))
            finally:
                q.close()

        try:
            t_qmp = threading.Thread(target=qmp_mmio_thread, daemon=True)
            t_qmp.start()
            self.assertTrue(mmio_seen.wait(timeout=5.0))
            self.assertTrue(backpressure_done.wait(timeout=5.0))

            cpu0 = read_proc_cpu_sec(proc.pid)
            t0 = time.monotonic()
            time.sleep(0.4)
            cpu1 = read_proc_cpu_sec(proc.pid)
            t1 = time.monotonic()
            cpu_ratio = (cpu1 - cpu0) / max(t1 - t0, 1e-6)
            self.assertLess(
                cpu_ratio, 0.5,
                f"rp_dev_timed_wait_slot() busy-spun under pending_tx backpressure "
                f"(cpu_ratio={cpu_ratio:.2f})",
            )

            drain_now.set()
            t_qmp.join(timeout=5.0)
            t_peer.join(timeout=5.0)
            self.assertEqual(peer_errors, [])
            self.assertTrue(qmp_resp and "0x12345678" in qmp_resp[0], qmp_resp)
        finally:
            drain_now.set()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
            t_peer.join(timeout=4)
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_dma_64bit_addr_wraparound_rejected(self):
        """64-bit DMA address wraparound must return ADDR_ERROR without touching GPA 0."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        done = threading.Event()

        def qtest(qt):
            self.assertTrue(done.wait(timeout=6))

        def peer(conn):
            seed = b"\xAA" * 32
            # Seed low guest RAM at GPA 0x0..0x20.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7101, 0, 1, addr=0x0, length=32,
                stream_width=32, data=seed,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf,
                             RP_RESP_OK)

            # 1) Incremental write wrapping past UINT64_MAX must fail with
            #    RP_RESP_ADDR_ERROR and leave GPA 0x0..0x20 untouched.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7102, 0, 1, addr=0xfffffffffffffff0, length=32,
                stream_width=32, data=b"\xBB" * 16 + b"\xCC" * 16,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf,
                             RP_RESP_ADDR_ERROR)

            # 2) byte_en write skipping bytes 0..15 must also be rejected
            #    instead of wrapping into GPA 0x0 and returning RP_RESP_OK.
            be = b"\x00" * 16 + b"\xff" * 16
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7103, 0, 1, addr=0xfffffffffffffff0, length=32,
                stream_width=32, data=b"\xDD" * 32, byte_en=be,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf,
                             RP_RESP_ADDR_ERROR)

            # 3) Streaming write whose stream window wraps past UINT64_MAX
            #    must also be rejected.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 7104, 0, 1, addr=0xfffffffffffffff8, length=32,
                stream_width=16, data=b"\xEE" * 32,
            ))
            rsp = _recv_pkt(conn)
            self.assertEqual((_unpack_busaccess_ext(rsp[5])[1] >> 8) & 0xf,
                             RP_RESP_ADDR_ERROR)

            # Verify GPA 0x0..0x20 is completely intact.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 7105, 0, 1, addr=0x0, length=32, stream_width=32,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, _, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(rdata, seed)

            # 4) Small byte_en read wrapping past UINT64_MAX must return
            #    RP_RESP_ADDR_ERROR and zeroed data (not GPA 0x0 contents).
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 7106, 0, 1, addr=0xfffffffffffffff0, length=32,
                stream_width=32, byte_en=be,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)
            self.assertEqual(alen, 32)
            self.assertEqual(rdata, bytes(32))

            # 5) Large (>512B) read wrapping past UINT64_MAX must return
            #    RP_RESP_ADDR_ERROR and zeroed data.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 7107, 0, 1, addr=0xfffffffffffffe00, length=1024,
                stream_width=1024,
            ))
            rsp = _recv_pkt(conn)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)
            self.assertEqual(alen, 1024)
            self.assertEqual(rdata, bytes(1024))

            done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
            ],
            qtest, peer,
        )


    def test_iommu_scattered_gt64_pages_direct_ram_rw(self):
        """Scattered VT-d DMA (>64 non-contiguous 4 KiB pages) with width=8 must stay on direct-RAM path."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("intel-iommu")

        iommu_ready = threading.Event()
        peer_done = threading.Event()

        dmar_base = 0xfed90000
        dmar_gcmd = dmar_base + 0x18
        dmar_rtaddr = dmar_base + 0x20
        vtd_gcmd_srtp = 1 << 30
        vtd_gcmd_te = 1 << 31

        root_gpa = 0x100000
        ctx_gpa = 0x101000
        pml4_gpa = 0x102000
        pdpt_gpa = 0x103000
        pd_gpa = 0x104000
        pt_gpa = 0x105000

        # 70 non-contiguous 4 KiB pages (> RP_DMA_ZERO_COPY_MAX_SEGS = 64),
        # spaced 8 KiB apart so none coalesce.
        num_pages = 70
        page_gpas = [0x200000 + i * 0x2000 for i in range(num_pages)]
        total_len = num_pages * 4096
        payload = bytes(((i * 37 + (i >> 8) * 13 + 5) & 0xff)
                        for i in range(total_len))

        def write64(qt, addr, val):
            qt.writel(addr, val & 0xffffffff)
            qt.writel(addr + 4, (val >> 32) & 0xffffffff)

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            for tbl in (root_gpa, ctx_gpa, pml4_gpa, pdpt_gpa, pd_gpa, pt_gpa):
                qt.cmd(f"memset 0x{tbl:x} 0x1000 0x00")
            write64(qt, root_gpa, ctx_gpa | 1)
            write64(qt, root_gpa + 8, 0)
            ctx_off = ctx_gpa + 0x20 * 16
            write64(qt, ctx_off, pml4_gpa | 1)
            write64(qt, ctx_off + 8, 2 | (1 << 8))
            write64(qt, pml4_gpa, pdpt_gpa | 0x3)
            write64(qt, pdpt_gpa, pd_gpa | 0x3)
            write64(qt, pd_gpa, pt_gpa | 0x3)
            for idx, gpa in enumerate(page_gpas):
                write64(qt, pt_gpa + idx * 8, gpa | 0x3)
            write64(qt, dmar_rtaddr, root_gpa)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp | vtd_gcmd_te)
            iommu_ready.set()
            self.assertTrue(peer_done.wait(timeout=10))
            # Spot-check first, 65th, and last scattered guest pages directly.
            for idx in (0, 64, num_pages - 1):
                got = bytes.fromhex(
                    qt.cmd(f"read 0x{page_gpas[idx]:x} 0x10").split()[-1][2:]
                )
                exp = payload[idx * 4096:idx * 4096 + 16]
                self.assertEqual(got, exp)

        def peer(conn):
            self.assertTrue(iommu_ready.wait(timeout=6))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 9301, 0, RP_PCI_DEV_DMA,
                addr=0x0, length=total_len, stream_width=total_len,
                width=8, data=payload,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9302, 0, RP_PCI_DEV_DMA,
                addr=0x0, length=total_len, stream_width=total_len,
                width=8,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, total_len)
            self.assertEqual(rdata, payload)
            peer_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "intel-iommu,id=iommu0",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4",
            ],
            qtest, peer,
        )
        self.assertTrue(peer_done.is_set())


    def test_iommu_scattered_gt128_pages_direct_ram_read(self):
        """Scattered VT-d DMA read (>128 non-contiguous 4 KiB pages) with width=1 exercises RPDmaReadMap growth."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")
        self.require_device("intel-iommu")

        iommu_ready = threading.Event()
        peer_done = threading.Event()

        dmar_base = 0xfed90000
        dmar_gcmd = dmar_base + 0x18
        dmar_rtaddr = dmar_base + 0x20
        vtd_gcmd_srtp = 1 << 30
        vtd_gcmd_te = 1 << 31

        root_gpa = 0x100000
        ctx_gpa = 0x101000
        pml4_gpa = 0x102000
        pdpt_gpa = 0x103000
        pd_gpa = 0x104000
        pt_gpa = 0x105000

        # 130 non-contiguous 4 KiB pages (>64 and >128 to exercise multiple
        # RPDmaReadMap reallocations), spaced 8 KiB apart so none coalesce.
        num_pages = 130
        page_gpas = [0x200000 + i * 0x2000 for i in range(num_pages)]
        total_len = num_pages * 4096
        payload = bytes(((i * 29 + (i >> 8) * 17 + 3) & 0xff)
                        for i in range(total_len))

        def write64(qt, addr, val):
            qt.writel(addr, val & 0xffffffff)
            qt.writel(addr + 4, (val >> 32) & 0xffffffff)

        def qtest(qt):
            qt.pci_cfg_writew(0, 4, 0, 0x04, 0x0004)
            for tbl in (root_gpa, ctx_gpa, pml4_gpa, pdpt_gpa, pd_gpa, pt_gpa):
                qt.cmd(f"memset 0x{tbl:x} 0x1000 0x00")
            write64(qt, root_gpa, ctx_gpa | 1)
            write64(qt, root_gpa + 8, 0)
            ctx_off = ctx_gpa + 0x20 * 16
            write64(qt, ctx_off, pml4_gpa | 1)
            write64(qt, ctx_off + 8, 2 | (1 << 8))
            write64(qt, pml4_gpa, pdpt_gpa | 0x3)
            write64(qt, pdpt_gpa, pd_gpa | 0x3)
            write64(qt, pd_gpa, pt_gpa | 0x3)
            for idx, gpa in enumerate(page_gpas):
                write64(qt, pt_gpa + idx * 8, gpa | 0x3)
            write64(qt, dmar_rtaddr, root_gpa)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp)
            qt.writel(dmar_gcmd, vtd_gcmd_srtp | vtd_gcmd_te)
            iommu_ready.set()
            self.assertTrue(peer_done.wait(timeout=10))

        def peer(conn):
            self.assertTrue(iommu_ready.wait(timeout=6))
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_WRITE, 9311, 0, RP_PCI_DEV_DMA,
                addr=0x0, length=total_len, stream_width=total_len,
                width=8, data=payload,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, _, _, _, _, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)

            # width=1 across 130 scattered pages: stays on zero-copy writev
            # direct-RAM path instead of falling back to 532,480 slow beats.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9312, 0, RP_PCI_DEV_DMA,
                addr=0x0, length=total_len, stream_width=total_len,
                width=1,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_OK)
            self.assertEqual(alen, total_len)
            self.assertEqual(rdata, payload)
            peer_done.set()

        self._run_with_qtest_and_peer(
            [
                "-device", "intel-iommu,id=iommu0",
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4",
            ],
            qtest, peer,
        )
        self.assertTrue(peer_done.is_set())
    def test_pci_remote_cap_drops_overlapping_remote_cap(self):
        """Overlapping remote-to-remote PCI capabilities must be dropped from the exposed cap chain."""
        self.require_device("remote-port")
        self.require_device("remote-port-pci-device")

        cfg = bytearray(256)
        cfg[0x06] = 0x10  # PCI_STATUS_CAP_LIST
        cfg[0x34] = 0x80  # PCI_CAPABILITY_LIST -> 0x80
        # Cap A @ 0x80: VNDR len 0x18 (0x80..0x97), next -> 0x88
        cfg[0x80] = 0x09
        cfg[0x81] = 0x88
        cfg[0x82] = 0x18
        # Cap B @ 0x88: VNDR len 0x08 (0x88..0x8f, overlaps Cap A), next -> 0xa0
        cfg[0x88] = 0x09
        cfg[0x89] = 0xa0
        cfg[0x8a] = 0x08
        # Cap C @ 0xa0: VNDR len 0x04 (0xa0..0xa3, non-overlapping), next -> 0x00
        cfg[0xa0] = 0x09
        cfg[0xa1] = 0x00
        cfg[0xa2] = 0x04

        caps_seen = []
        done = threading.Event()

        def qtest_fn(qt):
            ptr = qt.pci_cfg_readl(0, 4, 0, 0x34) & 0xfc
            while ptr != 0 and len(caps_seen) < 8:
                caps_seen.append(ptr)
                hdr = qt.pci_cfg_readl(0, 4, 0, ptr)
                ptr = (hdr >> 8) & 0xfc
            done.set()

        def peer_fn(conn):
            conn.settimeout(0.2)
            while not done.is_set():
                try:
                    pkt = _recv_pkt(conn)
                except socket.timeout:
                    continue
                if pkt is None:
                    break
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and dev == RP_PCI_DEV_CONFIG:
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    data = bytes(cfg[addr:addr + alen])
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts, data=data,
                    ))

        self._run_with_qtest_and_peer(
            [
                "-device", "remote-port-pci-device,rp-adaptor0=rp0,addr=0x4,"
                           "remote-config=on",
            ],
            qtest_fn, peer_fn,
        )
        self.assertEqual(caps_seen, [0x40, 0x80, 0xa0])


    def test_async_sync_backpressure_does_not_block_qmp(self):
        """Async sync_timer_hit under socket EAGAIN backpressure must not stall QMP/BQL."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = tempfile.mktemp(prefix="rp_sync_bp_", suffix=".sock")
        qmp_sock = tempfile.mktemp(prefix="rp_sync_bp_qmp_", suffix=".sock")

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-machine", "q35,accel=tcg",
                "-nographic", "-monitor", "none", "-serial", "none",
                "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                "-chardev", f"socket,id=rp0,path={rp_sock},server=off",
                "-device", "remote-port,id=rp,chrdev-id=rp0,sync=on,sync-quantum=50000000",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp,rp-chan0=1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        conn = None
        qmp_conn = None
        try:
            conn, _ = rp_srv.accept()
            conn.settimeout(5)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            _recv_pkt(conn)
            _send_hello(conn)

            # Saturate QEMU's TX socket buffer with 16 x 64 KiB DMA reads
            # without reading responses, so pending_tx is backed up when
            # sync_timer_hit() fires.
            for i in range(16):
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9500 + i, 0, 1, addr=0x0,
                    length=65536, stream_width=65536,
                ))

            # Wait past sync-quantum (50 ms) so sync_timer_hit() fires under EAGAIN.
            time.sleep(0.2)

            # QMP must stay responsive even while the peer socket is backpressured.
            qmp_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_conn.settimeout(1.5)
            qmp_conn.connect(qmp_sock)
            qmp_f = qmp_conn.makefile("rwb", buffering=0)
            greeting = json.loads(qmp_f.readline().decode())
            self.assertIn("QMP", greeting)
            qmp_f.write(b'{"execute":"qmp_capabilities"}\n')
            cap_rsp = json.loads(qmp_f.readline().decode())
            self.assertIn("return", cap_rsp)
            qmp_f.write(b'{"execute":"query-status"}\n')
            status_rsp = json.loads(qmp_f.readline().decode())
            self.assertIn("return", status_rsp)

            # Drain queued DMA responses and verify the queued RP_CMD_SYNC
            # arrives and completes cleanly once the peer resumes reading.
            seen_sync = False
            dma_resps = 0
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and (dma_resps < 16 or not seen_sync):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and (flags & RP_PKT_FLAGS_RESPONSE):
                    dma_resps += 1
                elif cmd == RP_CMD_SYNC and not (flags & RP_PKT_FLAGS_RESPONSE):
                    seen_sync = True
                    conn.sendall(struct.pack(
                        ">5I", RP_CMD_SYNC, len(body), pid,
                        RP_PKT_FLAGS_RESPONSE, dev,
                    ) + body)

            self.assertEqual(dma_resps, 16)
            self.assertTrue(seen_sync, "Expected queued RP_CMD_SYNC after draining socket")
        finally:
            if qmp_conn:
                qmp_conn.close()
            if conn:
                conn.close()
            rp_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_pending_peer_sync_flush_preserves_wire_order_under_backpressure(self):
        """Flushing pending_peer_syncs in rp_dev_timed_wait_slot must not invert sync response order under EAGAIN."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-master")
        self.require_device("remote-port-memory-slave")

        rp_sock = tempfile.mktemp(prefix="rp_sync_ord_", suffix=".sock")
        qtest_sock = tempfile.mktemp(prefix="rp_sync_ord_qt_", suffix=".sock")

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        qt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qt_srv.bind(qtest_sock)
        qt_srv.listen(1)
        qt_srv.settimeout(5)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-machine", "q35,accel=tcg",
                "-icount", "shift=0,align=off,sleep=off",
                "-nographic", "-monitor", "none", "-serial", "none",
                "-qtest", f"unix:{qtest_sock}",
                "-chardev", f"socket,id=rp0,path={rp_sock},server=off",
                "-device", "remote-port,id=rp,chrdev-id=rp0,sync=on,sync-quantum=1000000000",
                "-device", "remote-port-memory-master,rp-adaptor0=rp,rp-chan0=0,"
                           "map-num=1,map-offset=0xe0000000,map-size=0x1000",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp,rp-chan0=1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        conn = None
        qt_conn = None
        sync_resp_ids = []
        mmio_done = threading.Event()
        try:
            qt_conn, _ = qt_srv.accept()
            qt = _QTestClient(qt_conn)
            conn, _ = rp_srv.accept()
            conn.settimeout(5)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            _recv_pkt(conn)
            _send_hello(conn)

            # Queue 128 future peer syncs so they sit in s->pending_peer_syncs.
            # Flushing 128 * 28 = 3584 bytes after RP_CMD_READ guarantees EAGAIN
            # mid-loop when draining the saturated socket in small increments.
            far_ts = 10**12
            init_syncs = 128
            for sid in range(1, init_syncs + 1):
                conn.sendall(struct.pack(">5IQ", RP_CMD_SYNC, 8, sid, 0, 0, far_ts))
            time.sleep(0.1)

            # Saturate QEMU's TX socket buffer and pending_tx with 12 x 64 KiB DMA reads.
            num_dma = 12
            for i in range(num_dma):
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9600 + i, 0, 1, addr=0x0,
                    length=65536, stream_width=65536,
                ))
            time.sleep(0.15)

            def do_mmio():
                qt.readl(0xe0000000)
                mmio_done.set()

            mmio_th = threading.Thread(target=do_mmio, daemon=True)
            mmio_th.start()
            time.sleep(0.05)

            # Trickle-read in 512-byte steps while periodically sending new syncs
            # (ids 1001..1040). As soon as pending_tx drains RP_CMD_READ into the
            # kernel socket buffer, QEMU enters rp_flush_pending_peer_syncs_locked()
            # and hits EAGAIN mid-flush; with blocking rp_write(), rp_write_backoff()
            # re-enters rp_process() -> rp_cmd_sync() and emits id >= 1001 ahead of
            # remaining queued syncs (<= 128).
            raw_buf = bytearray()
            next_late_id = 1001
            late_sent = 0
            total_dma_bytes = num_dma * (56 + 65536)
            drained = 0
            while drained < total_dma_bytes:
                chunk = conn.recv(min(1024, total_dma_bytes - drained))
                self.assertTrue(chunk)
                raw_buf.extend(chunk)
                drained += len(chunk)
                if drained >= total_dma_bytes - 256 * 1024 and late_sent < 40 and (drained % 4096) < 1024:
                    conn.sendall(struct.pack(">5IQ", RP_CMD_SYNC, 8, next_late_id, 0, 0, far_ts))
                    next_late_id += 1
                    late_sent += 1
                    time.sleep(0.005)

            # Parse buffered DMA packets, then drain remaining sync/MMIO packets.
            def pop_pkt():
                while len(raw_buf) < 20:
                    data = conn.recv(4096)
                    if not data:
                        return None
                    raw_buf.extend(data)
                cmd, plen, pid, flags, dev = struct.unpack(">5I", raw_buf[:20])
                while len(raw_buf) < 20 + plen:
                    data = conn.recv(4096)
                    if not data:
                        return None
                    raw_buf.extend(data)
                body = bytes(raw_buf[20:20 + plen])
                del raw_buf[:20 + plen]
                return cmd, plen, pid, flags, dev, body

            expected_syncs = init_syncs + late_sent
            mmio_replied = False
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and (len(sync_resp_ids) < expected_syncs or not mmio_replied):
                pkt = pop_pkt()
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and dev == 0 and not (flags & RP_PKT_FLAGS_RESPONSE):
                    ts, _, addr, alen, _, _, _, _ = _unpack_busaccess_ext(body)
                    conn.sendall(_pack_busaccess_ext(
                        RP_CMD_READ, pid, RP_PKT_FLAGS_RESPONSE, dev,
                        addr, alen, ts=ts, data=struct.pack("<I", 0x12345678),
                    ))
                    mmio_replied = True
                elif cmd == RP_CMD_SYNC and (flags & RP_PKT_FLAGS_RESPONSE):
                    sync_resp_ids.append(pid)

            self.assertTrue(mmio_done.wait(timeout=4.0))
            expected_order = list(range(1, init_syncs + 1)) + list(range(1001, 1001 + late_sent))
            self.assertEqual(sync_resp_ids, expected_order)
        finally:
            if qt_conn:
                qt_conn.close()
            if conn:
                conn.close()
            qt_srv.close()
            rp_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qtest_sock):
                if os.path.exists(p):
                    os.unlink(p)


    def test_icount_peer_sync_timer_backpressure_does_not_block_qmp(self):
        """rp_peer_sync_timer_cb under socket EAGAIN backpressure must not stall QMP/BQL."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        rp_sock = tempfile.mktemp(prefix="rp_peersync_bp_", suffix=".sock")
        qmp_sock = tempfile.mktemp(prefix="rp_peersync_bp_qmp_", suffix=".sock")

        rp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rp_srv.bind(rp_sock)
        rp_srv.listen(1)
        rp_srv.settimeout(5)

        proc = subprocess.Popen(
            [
                self.qemu_bin,
                "-machine", "q35,accel=tcg",
                "-icount", "shift=4", "-S",
                "-nographic", "-monitor", "none", "-serial", "none",
                "-qmp", f"unix:{qmp_sock},server=on,wait=off",
                "-chardev", f"socket,id=rp0,path={rp_sock},server=off",
                "-device", "remote-port,id=rp,chrdev-id=rp0,sync=off,sync-quantum=1000000",
                "-device", "remote-port-memory-slave,rp-adaptor0=rp,rp-chan0=1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        conn = None
        qmp_conn = None
        try:
            conn, _ = rp_srv.accept()
            conn.settimeout(5)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            _recv_pkt(conn)
            _send_hello(conn)

            # While paused (-S, vmclk == 0), schedule a future peer sync timer
            # so rp_peer_sync_timer_cb() will fire once virtual clock advances.
            target_ts = 5_000_000
            conn.sendall(_pack_sync(2051, 0, 0, target_ts))

            # Saturate QEMU's TX socket buffer and pending_tx with 16 x 64 KiB
            # DMA reads without reading responses.
            for i in range(16):
                conn.sendall(_pack_busaccess_ext(
                    RP_CMD_READ, 9700 + i, 0, 1, addr=0x0,
                    length=65536, stream_width=65536,
                ))
            time.sleep(0.15)

            # Connect QMP and resume VM so virtual clock advances past target_ts
            # and fires rp_peer_sync_timer_cb() under EAGAIN backpressure.
            for _ in range(100):
                if os.path.exists(qmp_sock):
                    break
                time.sleep(0.05)
            qmp_conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_conn.settimeout(1.5)
            qmp_conn.connect(qmp_sock)
            qmp_f = qmp_conn.makefile("rwb", buffering=0)
            greeting = json.loads(qmp_f.readline().decode())
            self.assertIn("QMP", greeting)
            qmp_f.write(b'{"execute":"qmp_capabilities"}\n')
            cap_rsp = json.loads(qmp_f.readline().decode())
            self.assertIn("return", cap_rsp)
            qmp_f.write(b'{"execute":"cont"}\n')
            cont_rsp = None
            for _ in range(4):
                msg = json.loads(qmp_f.readline().decode())
                if "return" in msg:
                    cont_rsp = msg
                    break
            self.assertIsNotNone(cont_rsp)

            # Wait for virtual clock to cross target_ts and fire rp_peer_sync_timer_cb().
            time.sleep(0.25)

            # QMP must stay responsive even while the peer socket is backpressured.
            qmp_f.write(b'{"execute":"query-status"}\n')
            status_rsp = None
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                line = qmp_f.readline().decode()
                self.assertTrue(line, "QMP closed unexpectedly")
                msg = json.loads(line)
                if "return" in msg:
                    status_rsp = msg
                    break
            self.assertIsNotNone(status_rsp, "QMP query-status timed out while peer socket backpressured")

            # Drain queued DMA responses and verify the queued RP_CMD_SYNC
            # response arrives cleanly once the peer resumes reading.
            seen_sync_rsp = False
            dma_resps = 0
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and (dma_resps < 16 or not seen_sync_rsp):
                pkt = _recv_pkt(conn)
                self.assertIsNotNone(pkt)
                cmd, _, pid, flags, dev, body = pkt
                if cmd == RP_CMD_READ and (flags & RP_PKT_FLAGS_RESPONSE):
                    dma_resps += 1
                elif cmd == RP_CMD_SYNC and (flags & RP_PKT_FLAGS_RESPONSE) and pid == 2051:
                    seen_sync_rsp = True
                    rsp_ts = struct.unpack(">Q", body[:8])[0]
                    self.assertGreaterEqual(rsp_ts, target_ts)

            self.assertEqual(dma_resps, 16)
            self.assertTrue(seen_sync_rsp, "Expected queued RP_CMD_SYNC response after draining socket")
        finally:
            if qmp_conn:
                qmp_conn.close()
            if conn:
                conn.close()
            rp_srv.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for p in (rp_sock, qmp_sock):
                if os.path.exists(p):
                    os.unlink(p)

    def test_malformed_large_dma_read_no_heap_spike(self):
        """Malformed large DMA reads must stream zeros via rp_write_hdr_and_zeros."""
        self.require_device("remote-port")
        self.require_device("remote-port-memory-slave")

        def get_hwm_kb(pid):
            with open(f"/proc/{pid}/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmHWM:"):
                        return int(line.split()[1])
            return 0

        rp_sock = self._sock_path(f"rp-large-err-{time.monotonic_ns()}.sock")
        proc = subprocess.Popen([
            self.qemu_bin, "-M", "q35", "-accel", "qtest",
            "-display", "none", "-nodefaults",
            "-chardev", f"socket,id=rpc,path={rp_sock},server=on,wait=off",
            "-device", "remote-port,id=rp0,chrdev-id=rpc",
            "-device", "remote-port-memory-slave,rp-adaptor0=rp0,rp-chan0=1",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        conn = None
        try:
            deadline = time.monotonic() + 5
            while not os.path.exists(rp_sock) and time.monotonic() < deadline:
                time.sleep(0.02)
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(10)
            conn.connect(rp_sock)
            self.assertEqual(_recv_pkt(conn)[0], RP_CMD_HELLO)
            _send_hello(conn)

            # Warm up once with a small DMA read so baseline VmHWM is settled.
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9400, 0, 1, addr=0x0, length=4, stream_width=4,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            hwm_before = get_hwm_kb(proc.pid)
            self.assertGreater(hwm_before, 0)

            # 1) Invalid non-pow2 width=3 on a 32 MiB DMA read.
            # Without the fix, rp_memory_slave_dma_rw() allocates and zeroes a
            # 32 MiB heap_data buffer in addition to any pending_tx buffer
            # (~60 MiB VmHWM spike). With rp_write_hdr_and_zeros(), no
            # heap_data buffer is allocated (<= 32 MiB + minor overhead).
            big_len = 32 * 1024 * 1024
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9401, 0, 1, addr=0x0, length=big_len,
                stream_width=big_len, width=3,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)
            self.assertEqual(alen, big_len)
            self.assertEqual(rdata, bytes(big_len))

            hwm_after = get_hwm_kb(proc.pid)
            self.assertLess(
                hwm_after - hwm_before, 40 * 1024,
                f"VmHWM spiked by {hwm_after - hwm_before} KiB "
                f"(before={hwm_before}, after={hwm_after})",
            )

            # 2) 64-bit address wraparound on a large (128 KiB > 64 KiB
            #    rp_zero_buf) DMA read exercises multi-chunk zero streaming.
            wrap_len = 128 * 1024
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9402, 0, 1, addr=0xfffffffffffe0001,
                length=wrap_len, stream_width=wrap_len,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_ADDR_ERROR)
            self.assertEqual(alen, wrap_len)
            self.assertEqual(rdata, bytes(wrap_len))

            # 3) Zero stream_width with width=0 on a 32 MiB DMA read must also
            #    hit the zero-alloc error path instead of g_malloc(big_len).
            hwm_before_sw0 = get_hwm_kb(proc.pid)
            conn.sendall(_pack_busaccess_ext(
                RP_CMD_READ, 9403, 0, 1, addr=0x0, length=big_len,
                stream_width=0, width=0,
            ))
            rsp = _recv_pkt(conn)
            self.assertIsNotNone(rsp)
            _, attrs, _, alen, _, _, rdata, _ = _unpack_busaccess_ext(rsp[5])
            self.assertEqual((attrs >> 8) & 0xf, RP_RESP_BUS_GENERIC_ERROR)
            self.assertEqual(alen, big_len)
            self.assertEqual(rdata, bytes(big_len))

            hwm_after_sw0 = get_hwm_kb(proc.pid)
            self.assertLess(
                hwm_after_sw0 - hwm_before_sw0, 40 * 1024,
                f"VmHWM spiked by {hwm_after_sw0 - hwm_before_sw0} KiB "
                f"(before={hwm_before_sw0}, after={hwm_after_sw0})",
            )
        finally:
            if conn:
                conn.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if os.path.exists(rp_sock):
                os.unlink(rp_sock)

if __name__ == "__main__":
    QemuSystemTest.main()
