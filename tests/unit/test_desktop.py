import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agy_box_cli import config, desktop


class DesktopTests(unittest.TestCase):
    def test_fixed_command_and_escaped_metadata(self):
        box_id = "0123456789abcdef"
        resources = desktop.render(box_id, 'Box "x" \\ %f ; $()', "#12ab34")
        self.assertEqual(len(resources), 4)
        entry = resources["applications/agy-box-cli-" + box_id + ".desktop"]
        self.assertIn("Exec=/usr/bin/agy-box-cli desktop-open " + box_id + "\n", entry)
        self.assertIn('Name=AGY: Box "x" \\\\ %f ; $()\n', entry)
        profile = resources["konsole/agy-box-cli-" + box_id + ".profile"]
        self.assertIn("Command=/usr/bin/agy-box-cli open " + box_id + "\n", profile)
        self.assertIn("LocalTabTitleFormat=AGY: Box", profile)
        self.assertLess(profile.index("LocalTabTitleFormat="), profile.index("[Appearance]"))
        self.assertIn("TabColor=18,171,52", profile)
        scheme = resources["konsole/agy-box-cli-" + box_id + ".colorscheme"]
        self.assertIn("[Color0]\nColor=164,174,187\n", scheme)
        self.assertIn("[Color4]\nColor=132,183,255\n", scheme)
        self.assertIn("[Color0Intense]", scheme)
        self.assertIn("[Color0Faint]", scheme)
        self.assertIn('fill="#12ab34"', next(v for k,v in resources.items() if k.endswith(".svg")))
        for invalid in ("../etc", "a" * 17, ""):
            with self.assertRaises(config.ConfigError):
                desktop.render(invalid, "Box", "#123456")
        with self.assertRaises(config.ConfigError):
            desktop.render(box_id, "bad\nExec=malicious", "#123456")


    def test_protocol_restriction(self):
        from agy_box_cli import display
        from agy_box_cli.state import StateError
        safe = "\n".join(f"interface: '{x}', version: 1, name: 1" for x in
                         ("wl_compositor", "xdg_wm_base", "wl_data_device_manager"))
        self.assertIn("wl_compositor", display.globals_from_info(safe))
        for interface in ("org_kde_kwin_fake_input", "zkde_screencast_unstable_v1",
                          "org_kde_plasma_window_management", "ext_data_control_manager_v1"):
            with self.assertRaises(StateError):
                display.globals_from_info(safe + "\ninterface: '" + interface + "', version: 1, name: 2")
        with self.assertRaises(StateError):
            display.globals_from_info("interface: 'wl_compositor', version: 1, name: 1")


    def test_exact_native_weston_local_interfaces(self):
        from agy_box_cli import display
        from agy_box_cli.state import StateError
        def info(names):
            return "\n".join(f"interface: '{x}', version: 1, name: {i}"
                             for i, x in enumerate(names, 1))
        normal = ("wl_compositor", "xdg_wm_base", "wl_data_device_manager")
        native = normal + tuple(sorted(display.WESTON_LOCAL))
        with self.assertRaises(StateError):
            display.globals_from_info(info(native))
        self.assertEqual(display.globals_from_info(info(native), nested=True), set(native))
        for bad in ("weston_capture_v2", "weston_debug_v1", "ext_image_copy_capture_manager_v1",
                    "org_kde_kwin_fake_input", "zwlr_virtual_keyboard_manager_v1",
                    "ext_foreign_toplevel_list_v1", "zwlr_output_manager_v1"):
            with self.subTest(bad=bad), self.assertRaises(StateError):
                display.globals_from_info(info(native + (bad,)), nested=True)


    def test_read_only_output_is_not_output_control(self):
        from agy_box_cli import display
        names = {"wl_compositor", "xdg_wm_base", "wl_data_device_manager",
                 "zxdg_output_manager_v1"}
        info = "\n".join(f"interface: '{name}', version: 1, name: {i}"
                         for i, name in enumerate(sorted(names), 1))
        self.assertEqual(display.globals_from_info(info), names)
        self.assertEqual(display.globals_from_info(info, nested=True), names)
        self.assertEqual(display.sensitive_globals(names | {"zwlr_output_manager_v1",
                         "kde_output_management_v2"}), ["kde_output_management_v2",
                                                       "zwlr_output_manager_v1"])


    def test_native_kwin_and_wrapper_identity(self):
        from agy_box_cli import display
        def exact(path, executable):
            return (path, executable) in {
                ("/proc/10/exe", display.KWIN_WRAPPER),
                ("/proc/11/exe", display.KWIN),
                ("/proc/12/exe", display.KWIN),
            }

        def proc_text(path, children="11", child_uid=1000, ppid=10):
            if str(path).endswith("/children"):
                return children
            return f"PPid:\t{ppid}\nUid:\t{child_uid}\t{child_uid}\t{child_uid}\t{child_uid}\n"

        with patch.object(display.os.path, "samefile", side_effect=exact):
            self.assertEqual(display._kwin_pid(11, 1000), 11)
            self.assertIsNone(display._kwin_pid(19, 1000))
            for children, uid, ppid, expected in (
                ("11", 1000, 10, 11),
                ("", 1000, 10, None),
                ("99", 1000, 10, None),
                ("11", 1001, 10, None),
                ("11", 1000, 19, None),
                ("11 12", 1000, 10, None),
                ("12", 1000, 10, 12),
            ):
                with self.subTest(children=children, uid=uid, ppid=ppid), patch.object(
                    display.Path, "read_text", autospec=True,
                    side_effect=lambda path: proc_text(path, children, uid, ppid)
                ):
                    self.assertEqual(display._kwin_pid(10, 1000), expected)
            with patch.object(display.Path, "read_text", side_effect=FileNotFoundError):
                with self.assertRaises(FileNotFoundError):
                    display._kwin_pid(10, 1000)

    def test_parent_round_trip_is_unprivileged_and_bounded(self):
        from agy_box_cli import display
        operator = SimpleNamespace(pw_uid=1000, pw_gid=1000)
        endpoint = "/run/user/1000/wayland-0"
        with patch.object(display.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"interface: 'wl_seat',\ninterface: 'ext_data_control_manager_v1',\n"
            self.assertTrue(display._parent_ready(operator, endpoint))
            args, kwargs = run.call_args
            self.assertEqual(args, ([display.INFO],))
            self.assertEqual((kwargs["user"], kwargs["group"], kwargs["extra_groups"]),
                             (1000, 1000, []))
            self.assertEqual(kwargs["env"]["WAYLAND_DISPLAY"], endpoint)
            self.assertEqual(kwargs["timeout"], 5)
            self.assertEqual(kwargs["stdout"], display.subprocess.PIPE)
            parent = display.Parent("wayland-0", 1, 2, 3)
            self.assertTrue(display.parent_clipboard_available(operator, parent))
            run.return_value.stdout = b"interface: 'wl_seat',\n"
            self.assertFalse(display.parent_clipboard_available(operator, parent))
            run.return_value.returncode = 1
            self.assertFalse(display._parent_ready(operator, endpoint))

    def test_native_chromium_proc_title(self):
        import runpy
        from pathlib import Path
        parse = runpy.run_path(str(Path(__file__).parents[1] /
                                   "integration/desktop_ci.py"))["process_arguments"]
        argv = [b"/usr/lib64/chromium-browser/chromium-browser", b"--type=renderer",
                b"--password-store=gnome-libsecret"]
        self.assertEqual(parse(b"\0".join(argv) + b"\0"), argv)
        self.assertEqual(parse(b" ".join(argv) + b"\0"), argv)
