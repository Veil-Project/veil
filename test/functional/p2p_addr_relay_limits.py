#!/usr/bin/env python3
# Copyright (c) 2026 The Veil developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test addr rate limiting and BIP155 addrv2 relay over the P2P interface.

- A new inbound peer cannot have a full addr message processed: its token
  bucket starts with one token and refills from the moment it connected.
- A peer that sent sendaddrv2 gets Tor v3 addresses in addrv2 messages; a peer
  that did not gets legacy addr messages without them.
- sendaddrv2 is only sent to peers at the addrv2 protocol version.
"""
import time

from test_framework.messages import (
    CAddress,
    CAddressV2,
    msg_addr,
    msg_addrv2,
    msg_getaddr,
    msg_sendaddrv2,
    msg_verack,
    NODE_NETWORK,
)
from test_framework.mininode import P2PInterface, mininode_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, wait_until

ADDRV2_SEND_VERSION = 70030
LEGACY_VERSION = 70029


class VeilPeer(P2PInterface):
    """A test peer that speaks Veil's protocol version and, optionally, asks
    for addrv2 (sendaddrv2 between version and verack, as BIP155 requires)."""

    def __init__(self, version=ADDRV2_SEND_VERSION, send_addrv2=False):
        super().__init__()
        self.version = version
        self.send_addrv2 = send_addrv2
        self.addrs = []
        self.addrv2s = []

    def peer_connect(self, *args, **kwargs):
        create_conn = super().peer_connect(*args, **kwargs)
        self.on_connection_send_msg.nVersion = self.version
        return create_conn

    def on_version(self, message):
        if self.send_addrv2:
            self.send_message(msg_sendaddrv2())
        self.send_message(msg_verack())
        self.nServices = message.nServices

    def on_addr(self, message):
        self.addrs.extend(message.addrs)

    def on_addrv2(self, message):
        self.addrv2s.extend(message.addrs)


def ipv4(i):
    return "123.%d.%d.%d" % ((i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)


class AddrRelayLimitsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # node1: local peers are whitelisted (no rate limit) and onion is
        # reachable through a dummy proxy, so Tor v3 addresses are stored.
        self.extra_args = [[], ["-whitelist=127.0.0.1", "-onion=127.0.0.1:1"]]

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        self.test_rate_limit()
        self.test_sendaddrv2_version_gate()
        self.test_addrv2_relay()

    def test_rate_limit(self):
        self.log.info("A new peer's first 1000-address message is rate limited")
        node = self.nodes[0]
        peer = node.add_p2p_connection(VeilPeer())
        msg = msg_addr()
        now = int(time.time())
        for i in range(1000):
            a = CAddress()
            a.time = now
            a.nServices = NODE_NETWORK
            a.ip = ipv4(i)
            a.port = 58810
            msg.addrs.append(a)
        peer.send_and_ping(msg)
        info = node.getpeerinfo()[0]
        self.log.info("processed %d, rate limited %d", info['addr_processed'], info['addr_rate_limited'])
        assert_equal(info['addr_processed'] + info['addr_rate_limited'], 1000)
        # One starting token plus 0.1/s of refill since connecting.
        assert info['addr_processed'] <= 5, info['addr_processed']
        node.disconnect_p2ps()

    def test_sendaddrv2_version_gate(self):
        self.log.info("sendaddrv2 goes only to peers at the addrv2 protocol version")
        node = self.nodes[0]
        new = node.add_p2p_connection(VeilPeer(version=ADDRV2_SEND_VERSION))
        old = node.add_p2p_connection(VeilPeer(version=LEGACY_VERSION))
        new.sync_with_ping()
        old.sync_with_ping()
        with mininode_lock:
            assert_equal(new.message_count["sendaddrv2"], 1)
            assert_equal(old.message_count["sendaddrv2"], 0)
        node.disconnect_p2ps()

    def test_addrv2_relay(self):
        self.log.info("Tor v3 addresses go to addrv2 peers only")
        node = self.nodes[1]
        source = node.add_p2p_connection(VeilPeer(send_addrv2=True))
        now = int(time.time())
        msg = msg_addrv2()
        torv3 = set()
        for i in range(400):
            key = bytes([i & 0xff, (i >> 8) & 0xff]) + bytes([0x5a] * 30)
            torv3.add(key)
            msg.addrs.append(CAddressV2(CAddressV2.NET_TORV3, key, 58810, now, NODE_NETWORK))
        ips = set()
        for i in range(400):
            ip = ipv4(0x10000 + i * 257)
            ips.add(ip)
            msg.addrs.append(CAddressV2(CAddressV2.NET_IPV4, bytes(int(x) for x in ip.split(".")), 58810, now, NODE_NETWORK))
        source.send_and_ping(msg)

        v2_peer = node.add_p2p_connection(VeilPeer(send_addrv2=True))
        legacy_peer = node.add_p2p_connection(VeilPeer(send_addrv2=False))
        for p in (v2_peer, legacy_peer):
            p.sync_with_ping()
            p.send_message(msg_getaddr())

        # source and v2_peer asked for addrv2, legacy_peer did not
        assert_equal(sorted(p['addrv2'] for p in node.getpeerinfo()), [False, True, True])

        # Address replies are trickled out; allow for the Poisson delay.
        wait_until(lambda: len(v2_peer.addrv2s) > 0 and len(legacy_peer.addrs) > 0, timeout=180, lock=mininode_lock)
        with mininode_lock:
            assert_equal(len(v2_peer.addrs), 0)
            assert_equal(len(legacy_peer.addrv2s), 0)
            v2_torv3 = [a for a in v2_peer.addrv2s if a.net == CAddressV2.NET_TORV3]
            assert len(v2_torv3) > 0
            assert all(a.addr in torv3 for a in v2_torv3)
            # The legacy peer only gets addresses the legacy format can carry,
            # never a Tor v3 address flattened to an empty one.
            assert all(a.ip in ips for a in legacy_peer.addrs), [a.ip for a in legacy_peer.addrs if a.ip not in ips]


if __name__ == '__main__':
    AddrRelayLimitsTest().main()
