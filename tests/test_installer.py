import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error

import installer


class ParsingTests(unittest.TestCase):
    def test_device_states_and_model(self):
        output = ("List of devices attached\nabc device product:x model:Pixel_7 transport_id:1\n"
                  "xyz unauthorized usb:1-1\n")
        self.assertEqual(installer.parse_devices(output), [
            {"serial": "abc", "state": "device", "model": "Pixel 7"},
            {"serial": "xyz", "state": "unauthorized", "model": ""},
        ])

    def test_account_sections_only_include_active_accounts(self):
        output = ("User UserInfo{0:Owner}:\nAccounts: 1\n"
                  "  Account {name=user@example.com, type=com.google}\n\n"
                  "Account visibility:\nAccount {name=old, type=history}\n"
                  "User UserInfo{10:Work}:\nAccounts: 0\n")
        self.assertEqual(installer.parse_accounts(output), [
            {"name": "user@example.com", "type": "com.google"}])
        self.assertEqual(installer.parse_accounts("Accounts: 0\n"), [])

    def test_unknown_or_incomplete_account_output_fails_closed(self):
        for output in ("Permission Denial", "Accounts: 1\n", "Accounts: 1\nredacted\n"):
            with self.subTest(output=output), self.assertRaises(installer.InstallerError):
                installer.parse_accounts(output)

    def test_owners_and_unrecognized_output(self):
        self.assertEqual(installer.parse_owners("0 owners:\n"), [])
        self.assertEqual(installer.parse_owners(
            "2 owners:\nUser  0: admin=com.x/.Admin,DeviceOwner\n"
            "User 10: admin=com.y/.Admin,ProfileOwner\n"),
            ["User  0: admin=com.x/.Admin,DeviceOwner"])
        for output in ("Unknown command: list-owners", "1 owner:\n", ""):
            with self.subTest(output=output), self.assertRaises(installer.InstallerError):
                installer.parse_owners(output)

    def test_policy_dump_owner_detection(self):
        self.assertEqual(installer.parse_policy_owners(
            "Device Owner: null\nProfile Owner (User 10): admin=ComponentInfo{work/.Admin}\n"), [])
        self.assertEqual(installer.parse_policy_owners(
            "Device Owner: admin=ComponentInfo{com.example/.Admin}\n"), [
                "Device Owner: admin=ComponentInfo{com.example/.Admin}"])
        with self.assertRaises(installer.InstallerError):
            installer.parse_policy_owners("Device Policy Manager state\n")

    def test_both_manifest_generations_and_unknown(self):
        for admin, services in zip(installer.ADMIN, installer.SERVICES):
            dump = "\n".join([admin, *services])
            self.assertEqual(installer.find_components(dump), (admin, services))
        with self.assertRaises(installer.InstallerError):
            installer.find_components(installer.ADMIN[0])


class ProvisionTests(unittest.TestCase):
    def test_preflight_rejects_unauthorized(self):
        with mock.patch.object(installer, "command", return_value="List of devices attached\nabc unauthorized\n"):
            with self.assertRaises(installer.InstallerError):
                installer.preflight("abc")

    def test_preflight_falls_back_when_list_owners_is_unsupported(self):
        def fake_adb(serial, *args, **kwargs):
            if args[:3] == ("shell", "dumpsys", "account"):
                return "Accounts: 0"
            if args[:3] == ("shell", "dpm", "list-owners"):
                raise installer.InstallerError("usage: dpm\nError: unknown command 'list-owners'")
            if args[:3] == ("shell", "dumpsys", "device_policy"):
                return "Device Owner: null\n"
            raise AssertionError(args)

        with mock.patch.object(installer, "command",
                               return_value="List of devices attached\nabc device\n"), \
             mock.patch.object(installer, "adb", side_effect=fake_adb):
            self.assertEqual(installer.preflight("abc"), ([], []))

    def test_readiness_check_allows_unverified_owner_but_keeps_install_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            with mock.patch.object(installer, "preflight_check",
                                   return_value=([], [], False, "unrecognized Android owner format")):
                state.check("abc")
            checks = state.snapshot()["checks"]
            self.assertTrue(checks["ok"])
            self.assertFalse(checks["owner_verified"])
            self.assertEqual(checks["owner_error"], "unrecognized Android owner format")

    def test_preflight_blocks_existing_accounts_before_install(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")
            with mock.patch.object(installer, "preflight", return_value=([{"name": "a", "type": "b"}], [])), \
                 mock.patch.object(installer, "adb") as adb:
                with self.assertRaises(installer.InstallerError):
                    state.install("abc")
                adb.assert_not_called()
                self.assertFalse(state.snapshot()["checks"]["ok"])

    def test_install_does_not_modify_accessibility_services(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")

            def fake_adb(serial, *args, **kwargs):
                if args[:2] == ("install", "-r"):
                    return "Success"
                if args[:3] == ("shell", "dumpsys", "package"):
                    return "\n".join([installer.ADMIN[0], *installer.SERVICES[0]])
                if args[:3] == ("shell", "dpm", "set-device-owner"):
                    return "Success: Device owner set"
                if args[:2] == ("shell", "monkey"):
                    return "Events injected: 1"
                raise AssertionError("Unexpected device-changing ADB command: " + repr(args))

            owner = f"User  0: admin={installer.ADMIN[0]},DeviceOwner"
            with mock.patch.object(installer, "preflight",
                                   side_effect=[([], []), ([], [owner])]), \
                 mock.patch.object(installer, "adb", side_effect=fake_adb) as adb:
                state.install("abc")
                self.assertTrue(state.snapshot()["success"])
                self.assertTrue(state.snapshot()["owner_set"])
                adb.assert_any_call("abc", "shell", "dpm", "set-device-owner", installer.ADMIN[0],
                                    timeout=60)
                adb.assert_any_call("abc", "shell", "monkey", "-p", installer.PACKAGE, "-c",
                                    "android.intent.category.LAUNCHER", "1")
                self.assertEqual(adb.call_count, 4)

    def test_device_owner_verification_failure_is_not_success(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")
            responses = ["Success", "\n".join([installer.ADMIN[0], *installer.SERVICES[0]]),
                         "Success: Device owner set"]
            with mock.patch.object(installer, "preflight",
                                   side_effect=[([], []), ([], [])]), \
                 mock.patch.object(installer, "adb", side_effect=responses):
                with self.assertRaises(installer.InstallerError):
                    state.install("abc")
                self.assertFalse(state.snapshot()["success"])


class ReleaseTests(unittest.TestCase):
    def test_prerelease_fallback_only_for_no_stable_release(self):
        not_found = urllib.error.HTTPError(installer.API, 404, "not found", {}, None)
        with mock.patch.object(installer, "request_json", side_effect=[
            not_found, [{"draft": True, "prerelease": True},
                        {"draft": False, "prerelease": True, "tag_name": "v1"}],
        ]):
            self.assertEqual(installer.latest_release()["tag_name"], "v1")
        forbidden = urllib.error.HTTPError(installer.API, 403, "forbidden", {}, None)
        with mock.patch.object(installer, "request_json", side_effect=forbidden):
            with self.assertRaises(urllib.error.HTTPError):
                installer.latest_release()


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = installer.State(self.temp.name)
        self.server = installer.Server(self.state, "test-secret")
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        status = response.status
        connection.close()
        return status, data

    def test_origin_host_and_token_enforced(self):
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(self.request("GET", "/api/status")[0], 404)
        self.assertEqual(self.request("GET", "/api/status", {"X-Manul-Token": "test-secret"})[0], 200)
        self.assertEqual(self.request("POST", "/api/download", {
            "X-Manul-Token": "test-secret", "Origin": "https://evil.example"}, "{}")[0], 403)
        self.assertEqual(self.request("GET", "/", {"Host": "evil.example"})[0], 403)

    def test_upload_and_close(self):
        headers = {"X-Manul-Token": "test-secret", "X-File-Name": "test.apk"}
        self.assertEqual(self.request("POST", "/api/upload", headers, b"apk")[0], 200)
        self.assertEqual(Path(self.state.snapshot()["apk"]).read_bytes(), b"apk")
        self.assertEqual(self.request("POST", "/api/close", headers, "{}")[0], 200)
        self.assertIsNotNone(self.state.close_requested)
        self.request("GET", "/api/status", headers)
        self.assertIsNone(self.state.close_requested)
        status, data = self.request("POST", "/api/upload",
                                    {"X-Manul-Token": "test-secret", "X-File-Name": "bad.txt"}, b"x")
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data))


if __name__ == "__main__":
    unittest.main()
