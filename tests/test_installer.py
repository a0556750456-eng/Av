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
            "Device Policy Manager state\nEnabled Device Admins: 0\nDevice Owner: null\nProfile Owner (User 10): admin=ComponentInfo{work/.Admin}\n"), [])
        self.assertEqual(installer.parse_policy_owners(
            "Device Policy Manager state\nEnabled Device Admins: 1\nDevice Owner: admin=ComponentInfo{com.example/.Admin}\n"), [
                "Device Owner: admin=ComponentInfo{com.example/.Admin}"])
        with self.assertRaises(installer.InstallerError):
            installer.parse_policy_owners("Device Policy Manager state\n")

    def test_merge_components_preserves_other_apps_and_dedupes(self):
        existing = "com.other/.Service:com.manul.lock/.WhatsAppGuardAccessibilityService"
        merged = installer.merge_components(existing, installer.ACCESSIBILITY_SERVICES[:3])
        self.assertEqual(merged[0], "com.other/.Service")
        self.assertEqual(len(merged), 4)  # other + 3 Manul, WhatsApp not duplicated
        self.assertEqual(installer.merge_components("null", ["a/.B"]), ["a/.B"])
        self.assertEqual(installer.merge_components("", []), [])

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
                return "Device Policy Manager state\nEnabled Device Admins: 0\nDevice Owner: null\n"
            raise AssertionError(args)

        with mock.patch.object(installer, "command",
                               return_value="List of devices attached\nabc device\n"), \
             mock.patch.object(installer, "adb", side_effect=fake_adb):
            self.assertEqual(installer.preflight("abc"), ([], []))

    def test_owner_detection_falls_back_when_list_owners_format_is_unrecognized(self):
        def fake_adb(serial, *args, **kwargs):
            if args[:3] == ("shell", "dpm", "list-owners"):
                return "Android vendor-specific owner output"
            if args[:3] == ("shell", "dumpsys", "device_policy"):
                return ("Device Policy Manager state\nEnabled Device Admins: 1\nDevice Owner: admin=ComponentInfo{"
                        "com.manul.lock/.admin.ManulDeviceAdminReceiver}\n")
            raise AssertionError(args)

        with mock.patch.object(installer, "adb", side_effect=fake_adb):
            self.assertEqual(
                installer.read_device_owners("abc"),
                ["Device Owner: admin=ComponentInfo{com.manul.lock/.admin.ManulDeviceAdminReceiver}"],
            )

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
            with mock.patch.object(installer, "android_sdk_version", return_value=28), \
                 mock.patch.object(installer, "device_provisioned_state", return_value="0"), \
                 mock.patch.object(installer, "preflight", return_value=([{"name": "a", "type": "b"}], [])), \
                 mock.patch.object(installer, "adb") as adb:
                with self.assertRaises(installer.InstallerError):
                    state.install("abc")
                adb.assert_not_called()
                self.assertFalse(state.snapshot()["checks"]["ok"])

    def test_install_provisions_special_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")
            dump = "\n".join([installer.ADMIN[1], *installer.ACCESSIBILITY_SERVICES[:5],
                              installer.NOTIFICATION_LISTENER,
                              "android.permission.WRITE_SECURE_SETTINGS"])
            calls = []

            def fake_adb(serial, *args, **kwargs):
                calls.append(args)
                if args[:2] == ("install", "-r"):
                    return "Success"
                if args[:3] == ("shell", "dumpsys", "package"):
                    return dump + "\nWRITE_SECURE_SETTINGS: granted=true"
                if args[:3] == ("shell", "dpm", "set-device-owner"):
                    return "Success: Device owner set"
                if args[:4] == ("shell", "settings", "get", "secure"):
                    key = args[4]
                    if key == "enabled_accessibility_services":
                        return ":".join(["com.other/.Service",
                                         *installer.ACCESSIBILITY_SERVICES[:5]])
                    return installer.NOTIFICATION_LISTENER
                if args[:3] == ("shell", "appops", "get"):
                    return f"{args[4]}: allow"
                if args[:4] == ("shell", "dumpsys", "deviceidle", "whitelist"):
                    return installer.PACKAGE
                if args[:2] == ("shell", "monkey"):
                    return "Events injected: 1"
                return ""

            owner = f"User  0: admin={installer.ADMIN[1]},DeviceOwner"
            with mock.patch.object(installer, "android_sdk_version", return_value=28), \
                 mock.patch.object(installer, "device_provisioned_state", return_value="0"), \
                 mock.patch.object(installer, "preflight",
                                   side_effect=[([], []), ([], [owner])]), \
                 mock.patch.object(installer, "adb", side_effect=fake_adb):
                state.install("abc")
                self.assertTrue(state.snapshot()["success"])
                self.assertTrue(state.snapshot()["owner_set"])
                message = state.snapshot()["message"]
                self.assertIn("WRITE_SECURE_SETTINGS", message)
                self.assertIn("נגישות (5 שירותים)", message)
                self.assertNotIn("לא הופעלו אוטומטית", message)
                # Accessibility merge preserved the other app's service.
                put = next(c for c in calls if c[:5] == (
                    "shell", "settings", "put", "secure", "enabled_accessibility_services"))
                self.assertIn("com.other/.Service", put[5])
                for service in installer.ACCESSIBILITY_SERVICES[:5]:
                    self.assertIn(service, put[5])
                # Every special AppOp was set.
                ops = {c[5] for c in calls if c[:4] == ("shell", "appops", "set", "--uid")}
                self.assertEqual(ops, {op for op, _ in installer.SPECIAL_APPOPS})

    def test_accessibility_readback_failure_is_not_success(self):
        dump = "\n".join([installer.ADMIN[1], *installer.SERVICES[1]])

        def fake_adb(serial, *args, **kwargs):
            if args[:4] == ("shell", "settings", "get", "secure"):
                return "null"  # nothing actually enabled
            return ""

        with mock.patch.object(installer, "adb", side_effect=fake_adb):
            with self.assertRaises(installer.InstallerError):
                installer.provision_permissions("abc", dump)

    def test_diagnose_still_checks_owner_after_setup_is_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            with mock.patch.object(installer, "command",
                                   return_value="List of devices attached\nabc device\n"), \
                 mock.patch.object(installer, "android_sdk_version", return_value=29), \
                 mock.patch.object(installer, "adb", side_effect=[
                     "10", "Accounts: 0", "package dump",
                 ]), \
                 mock.patch.object(installer, "device_provisioned_state", return_value="1"), \
                 mock.patch.object(installer, "read_device_owners", return_value=[]) as owners:
                state.diagnose("abc")
            report = state.snapshot()["diagnostic"]
            self.assertIn("נמשיך לבדיקות ולפקודת DPM הרשמית", report)
            self.assertIn("Device Owner: לא מוגדר", report)
            self.assertNotIn("usage: dpm", report)
            owners.assert_called_once_with("abc")

    def test_install_does_not_preemptively_reject_completed_setup_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")
            with mock.patch.object(installer, "android_sdk_version", return_value=28), \
                 mock.patch.object(installer, "device_provisioned_state", return_value="1"), \
                 mock.patch.object(installer, "preflight", return_value=([{"name": "account", "type": "test"}], [])) as preflight:
                with self.assertRaisesRegex(installer.InstallerError, "נמצאו חשבונות"):
                    state.install("abc")
                preflight.assert_called_once_with("abc")

    def test_device_owner_verification_failure_is_not_success(self):
        with tempfile.TemporaryDirectory() as directory:
            state = installer.State(directory)
            path = Path(directory) / "app.apk"
            path.write_bytes(b"apk")
            state.select_file(path, "app.apk")
            responses = ["Success", "\n".join([installer.ADMIN[0], *installer.SERVICES[0]]),
                         "Success: Device owner set"]
            with mock.patch.object(installer, "android_sdk_version", return_value=28), \
                 mock.patch.object(installer, "device_provisioned_state", return_value="0"), \
                 mock.patch.object(installer, "preflight",
                                   side_effect=[([], []), ([], [])]), \
                 mock.patch.object(installer, "adb", side_effect=responses):
                with self.assertRaises(installer.InstallerError):
                    state.install("abc")
                self.assertFalse(state.snapshot()["success"])


class ReleaseTests(unittest.TestCase):
    def test_stable_release_is_preferred_over_newer_prerelease_fallback(self):
        not_found = urllib.error.HTTPError(installer.API, 404, "not found", {}, None)
        with mock.patch.object(installer, "request_json", side_effect=[
            not_found,
            [
                {"draft": False, "prerelease": True, "tag_name": "v2-beta"},
                {"draft": False, "prerelease": False, "tag_name": "v1-stable"},
            ],
        ]):
            self.assertEqual(installer.latest_release()["tag_name"], "v1-stable")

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
