import json
import sys
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent/"edge"))
import refresh as r


class Addresses(unittest.TestCase):
    def test_resolution(self):
        row = (2,1,0,"",("192.0.2.2",0))
        with patch.object(socket,"getaddrinfo",return_value=[row,row]) as dns:
            self.assertEqual(r.resolve("m.example.org"),"192.0.2.2")
            dns.return_value.append((2,1,0,"",("192.0.2.3",0)))
            with self.assertRaises(ValueError):
                r.resolve("m.example.org")
            self.assertEqual(r.resolve("192.0.2.8"),"192.0.2.8")
            with self.assertRaises(ValueError):
                r.resolve("127.0.0.1")

    def test_ip_boundaries(self):
        self.assertEqual(r.swap(b"10.0.0.1:80 110.0.0.1 10.0.0.13 10.0.0.1/24",
                                "10.0.0.1","192.0.2.2"),
                         b"192.0.2.2:80 110.0.0.1 10.0.0.13 10.0.0.1/24")

    def test_local_check_restore_and_retry(self):
        with tempfile.TemporaryDirectory() as d, patch.object(r,"STATE",Path(d)/"state"):
            settings=Path(d)/"nginx"
            settings.write_bytes(b"old")
            state=dict(role="web",management="192.0.2.2",web="192.0.2.3")
            cfg=dict(management="192.0.2.2",web="192.0.2.4")
            with patch.object(r,"run",return_value=b"[]") as cmd, \
                 patch.object(r,"collect",return_value=({settings:b"new"},[])), \
                 patch.object(r,"activate",side_effect=[RuntimeError(),None,None]) as action:
                with self.assertRaises(ValueError):
                    r.refresh(state,cfg)
                action.assert_not_called()
                cmd.return_value=b'[{"addr_info":[{"local":"192.0.2.4"}]}]'
                with self.assertRaises(RuntimeError):
                    r.refresh(state,cfg)
                self.assertEqual(settings.read_bytes(),b"old")
                self.assertFalse(r.STATE.exists())
                r.refresh(state,cfg)
                self.assertEqual(settings.read_bytes(),b"new")
                r.refresh(json.loads(r.STATE.read_text()),cfg)
                self.assertEqual(action.call_count,3)
