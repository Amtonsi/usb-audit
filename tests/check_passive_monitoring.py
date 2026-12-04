from pathlib import Path
import unittest


SRC = Path(__file__).resolve().parents[1] / "src"


class PassiveMonitoring(unittest.TestCase):
    def test_installer_does_not_set_device_access_denials(self):
        for name in ("Install.ps1", "Launcher.cs"):
            with self.subTest(name=name):
                text = (SRC / name).read_text("utf-8-sig")
                self.assertNotRegex(text, r"DenyInstanceIDs|Deny_Read|WriteProtect|pnputil.*disable")

    def test_no_direct_open_of_usb_roots(self):
        for name in ("Collector.ps1", "DeviceDenial.ps1"):
            with self.subTest(name=name):
                text = (SRC / name).read_text("utf-8-sig")
                self.assertNotRegex(text, r"ProbeRoot|New-VolumeChangeWatcher|DeviceIoControl")

    def test_transfers_do_not_open_files_or_probe_existence(self):
        text = (SRC / "TransferAudit.ps1").read_text("utf-8-sig")
        self.assertNotRegex(text, r"FileStream|GetFileAttributesW|InspectTarget|Get-TransferDigest|File\]::GetAttributes|Add-UsbDestinationNotice")


if __name__ == "__main__":
    unittest.main()
