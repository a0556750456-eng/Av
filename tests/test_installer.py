import tempfile
import unittest
from pathlib import Path
from unittest import mock

import installer


class ParsingTests(unittest.TestCase):
    def test_device_states_and_model(self):
        output = ("List of devices attached\nabc device product:x model:Pixel_7 transport_id:1\n"
                  "xyz unauthorized usb:1-1\n")
        self.assertEqual(installer.parse_devices(output), [
            {"serial": "abc", "state": "device", "model": "Pixel 7"},
            {"serial": "xyz", "state": "unauthorized", "model": ""},
        ])

    def test_owners_and_unrecognized_output(self):
        self.assertEqual(installer.parse_owners("0 owners:\n"), [])
        self.assertEqual(installer.parse_owners(
            "2 owners:\nUser  0: admin=com.x/.Admin,DeviceOwner\n"
            "User 10: admin=com.y/.Admin,ProfileOwner\n"),
            ["User  0: admin=com.x/.Admin,DeviceOwner"])
        for output in ("Unknown command: list-owners", "1 owner:\n", ""):
            with self.subTest(output=output), self.assertRaises(installer.InstallerError):
                installer.parse_owners(output)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = installer.State(self.temp.name)
        self.apk = Path(self.temp.name) / "manul.apk"
        self.apk.write_bytes(b"test apk")
        self.state.select_file(self.apk, "manul.apk")

    def test_install_only_installs_and_launches(self):
        def fake_adb(serial, *args, **kwargs):
            if args[:2] == ("install", "-r"):
                return "Success"
            if args[:2] == ("shell", "monkey"):
                return "Events injected: 1"
            return ""
        with mock.patch.object(installer, "preflight", return_value=([], [])), \
             mock.patch.object(installer, "adb", side_effect=fake_adb) as adb:
            self.state.install("abc")
        self.assertTrue(self.state.snapshot()["success"])
        calls = [c.args[1:] for c in adb.call_args_list]
        self.assertTrue(any(c[:3] == ("install", "-r", str(self.apk)) for c in calls))
        self.assertTrue(any(c[:2] == ("shell", "monkey") for c in calls))
        self.assertFalse(any("set-device-owner" in c for c in calls))
        self.assertFalse(any("settings" in c for c in calls))

    def test_existing_device_owner_stops_before_install(self):
        with mock.patch.object(installer, "preflight", return_value=([], ["DeviceOwner"])) as pre, \
             mock.patch.object(installer, "adb") as adb:
            with self.assertRaises(installer.InstallerError):
                self.state.install("abc")
        adb.assert_not_called()

    def test_version_downgrade_is_blocked(self):
        with mock.patch.object(installer, "preflight", return_value=([], [])), \
             mock.patch.object(installer, "adb", return_value="Failure [INSTALL_FAILED_VERSION_DOWNGRADE]"):
            with self.assertRaisesRegex(installer.InstallerError, "גרסה חדשה יותר"):
                self.state.install("abc")

    def test_no_downgrade_flag_or_owner_or_accessibility_commands(self):
        calls = []
        def fake_adb(serial, *args, **kwargs):
            calls.append(args)
            return "Success" if args[:2] == ("install", "-r") else "Events injected: 1"
        with mock.patch.object(installer, "preflight", return_value=([], [])), \
             mock.patch.object(installer, "adb", side_effect=fake_adb):
            self.state.install("abc")
        flat = [str(x) for call in calls for x in call]
        self.assertNotIn("-d", flat)
        self.assertNotIn("set-device-owner", flat)
        self.assertNotIn("settings", flat)


if __name__ == "__main__":
    unittest.main()
