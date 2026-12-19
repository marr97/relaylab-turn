import ipaddress
import os
import struct
import unittest

import relaylab


class TestStunTurn(unittest.TestCase):
    def test_header_and_tlv_padding(self):
        tx = b"\x01" * 12
        pkt = relaylab.build_stun(relaylab.MSG_BINDING_REQ, tx, [(relaylab.ATTR_USERNAME, b"abc")])
        self.assertEqual(len(pkt), 28)
        mtype, rtx, attrs = relaylab.parse_stun(pkt)
        self.assertEqual(mtype, relaylab.MSG_BINDING_REQ)
        self.assertEqual(rtx, tx)
        self.assertEqual(attrs[relaylab.ATTR_USERNAME], b"abc")

    def test_truncated_invalid(self):
        tx = b"\x02" * 12
        pkt = relaylab.build_stun(relaylab.MSG_BINDING_REQ, tx, [(relaylab.ATTR_USERNAME, b"abcd")])
        with self.assertRaises(ValueError):
            relaylab.parse_stun(pkt[:-2])

    def test_xor_address_roundtrip(self):
        enc = relaylab.encode_xor_addr("172.28.0.2", 49155)
        ip, port = relaylab.decode_xor_addr(enc)
        self.assertEqual((ip, port), ("172.28.0.2", 49155))

    def test_error_code_parse(self):
        self.assertEqual(relaylab.parse_error_code(b"\x00\x00\x04\x01"), 401)
        self.assertEqual(relaylab.parse_error_code(b"\x00\x00\x04\x26"), 438)
        self.assertEqual(relaylab.parse_error_code(b"\x00\x00\x04\x25"), 437)

    def test_public_ip_forbidden(self):
        net = ipaddress.IPv4Network("172.28.0.0/24")
        with self.assertRaises(ValueError):
            relaylab.validate_ip_allowed("8.8.8.8", net)
        relaylab.validate_ip_allowed("172.28.0.2", net)

    def test_nearest_rank_percentile(self):
        vals = list(range(1, 21))
        self.assertEqual(relaylab.percentile_nearest_rank(vals, 50), 10)
        self.assertEqual(relaylab.percentile_nearest_rank(vals, 95), 19)


if __name__ == "__main__":
    unittest.main()
