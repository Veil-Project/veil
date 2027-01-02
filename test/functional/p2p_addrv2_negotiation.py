#!/usr/bin/env python3
# Copyright (c) 2026 The Veil developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test BIP155 sendaddrv2 negotiation between two upgraded nodes.

Each node sends sendaddrv2 between version and verack, as BIP155 requires.
The receiver has to accept it there: a handler placed behind the verack gate
refuses it, scores the peer as misbehaving and never enables addrv2 relay.
"""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes_bi,
    wait_until,
)


class AddrV2NegotiationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        connect_nodes_bi(self.nodes, 0, 1)
        for node in self.nodes:
            wait_until(lambda: len(node.getpeerinfo()) >= 1 and
                       all(p['version'] != 0 for p in node.getpeerinfo()), timeout=30)

        self.log.info("Neither side penalizes the other's sendaddrv2")
        for node in self.nodes:
            for peer in node.getpeerinfo():
                assert_equal(peer['banscore'], 0)

        self.log.info("No node refused a sendaddrv2 message")
        for i in range(self.num_nodes):
            debug_log = os.path.join(self.nodes[i].datadir, 'regtest', 'debug.log')
            with open(debug_log, encoding='utf-8') as f:
                assert 'ProcessMessages(sendaddrv2' not in f.read()


if __name__ == '__main__':
    AddrV2NegotiationTest().main()
