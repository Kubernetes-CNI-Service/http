"""Authentication stays network-scoped, even for the same Unix username."""
import os
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from test_cases.test_v3125_auto_scheduler_and_ram_auth import _load_script_module
from monitor.tools import auto_schedule_contract as auto

ROOT = Path(__file__).resolve().parents[1]


class NetworkPasswords(unittest.TestCase):
    def test_backup_and_schedule(self):
        cgi = _load_script_module("cgi28", ROOT/"monitor/switch-collection-control.cgi")
        backup = _load_script_module("backup28", ROOT/"ztp/backup/yaml-collect.py")
        self.assertEqual(("eth","spx","ib","nvl"), auto.PLATFORM_PASSWORD_FIELDS)
        shared, platforms, error = cgi._extract_backup_passwords(
            {"password":["old"],"eth_password":["E"],"spx_password":["S"]})
        self.assertEqual("",error)
        self.assertEqual({"eth":"E","spx":"S","ib":"old","nvl":"old"}, platforms)
        with_blank = cgi._extract_backup_passwords({"password":["old"],"eth_password":["E"]})
        self.assertEqual("", with_blank[1]["spx"])
        r,w = os.pipe()
        os.write(w,json.dumps(platforms).encode())
        os.close(w)
        passwords = backup._read_passwords_json_fd(r)
        for kind in ("eth","eth_spx","spx","spx_leaf","spx_spine"):
            expected = "eth" if kind in ("eth","eth_spx") else "spx"
            self.assertEqual(expected, auto.resolve_platform_password_slot(kind))
            self.assertEqual(expected, backup._backup_category(kind))
            with patch.object(backup, "_collect_device_impl") as impl:
                backup.collect_device({"fmt":kind}, "unused", passwords["eth"], "", "", spx_pass=passwords["spx"])
                self.assertEqual(expected,impl.call_args.args[-1])
                self.assertEqual(passwords[expected],impl.call_args.args[2])
        with patch.object(backup,"_collect_device_impl") as impl:
            backup.collect_device({"fmt":"spx"},"unused",shared,"","")
            self.assertEqual("",impl.call_args.args[2])
