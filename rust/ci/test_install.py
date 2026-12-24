"""Offline replacement tests with inert release files. Run on Linux and Windows."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


class Replacement(unittest.TestCase):
    def install(self, windows, failure="", signature=True, bad_checksum=False, lock=False):
        name = "vorda-1.0.0-" + ("x86_64-pc-windows-msvc.exe" if windows else "x86_64-unknown-linux-musl")
        asset = self.release / name
        asset.write_bytes(b"new")
        (self.release / "SHA256SUMS").write_text(hashlib.sha256(b"new").hexdigest() + "  " + name + "\n")
        if bad_checksum:
            asset.write_bytes(b"bad checksum")
        sig = self.release / (name + ".minisig")
        if signature:
            sig.write_bytes(b"new sig")
        else:
            sig.unlink(missing_ok=True)
        env = dict(os.environ, VORDA_INSTALL_DIR=str(self.bin), VORDA_INSTALL_FROM=str(self.release),
                   VORDA_NO_MODIFY_PATH="1", FAIL_DEST=failure, PROCESSOR_ARCHITECTURE="AMD64",
                   FAIL_ONCE=str(self.root / "failed"), PATH=str(self.tools))
        if windows:
            env["FIXTURE_LOCK"] = "1" if lock else ""
            script = self.root / "install.ps1"
            script.write_text(r"""
$target = Join-Path $env:VORDA_INSTALL_DIR 'vorda.exe'
if ($env:FIXTURE_LOCK) {
    $held = [IO.File]::Open("$target.update.lock", 'OpenOrCreate', 'ReadWrite', 'None')
}
function Remove-Item {
    param($LiteralPath, [switch] $Force, [switch] $Recurse)
    if ($LiteralPath -eq (Join-Path $env:VORDA_INSTALL_DIR 'vorda.exe')) {
        throw 'cannot delete a running executable'
    }
    Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
}
function Move-Item {
    param($LiteralPath, $Destination, [switch] $Force)
    if ($Destination -eq $env:FAIL_DEST -and !(Test-Path -LiteralPath $env:FAIL_ONCE)) {
        [IO.File]::WriteAllText($env:FAIL_ONCE, 'failed')
        throw 'fixture move failure'
    }
    Microsoft.PowerShell.Management\Move-Item @PSBoundParameters
}
""" + (ROOT / "install.ps1").read_text())
            cmd = [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script]
        else:
            for tool in ("uname", "sh", "grep", "cut", "head", "cp", "mkdir", "sha256sum", "chmod", "rm", "mktemp"):
                (self.tools / tool).symlink_to(shutil.which(tool))
            move = self.tools / "mv"
            move.write_text("""#!/bin/sh
for dest do :; done
if [ "$dest" = "$FAIL_DEST" ] && [ ! -f "$FAIL_ONCE" ]; then
  echo failed > "$FAIL_ONCE"
  exit 17
fi
exec /bin/mv "$@"
""")
            move.chmod(0o755)
            cmd = ["/bin/sh", ROOT / "install.sh"]
        return subprocess.run(cmd, env=env, capture_output=True)

    def prepare(self, tmp, windows):
        # The installer writes full paths; hosted Windows runners give a short one (RUNNER~1).
        self.root = Path(tmp).resolve()
        self.bin, self.release, self.tools = [self.root / d for d in ("bin dir", "release", "tools")]
        for directory in (self.bin, self.release, self.tools):
            directory.mkdir()
        exe = self.bin / ("vorda.exe" if windows else "vorda")
        return exe, Path(str(exe) + ".minisig")

    @unittest.skipUnless(os.name == "posix", "Unix installer")
    def test_recovery_accepts_a_pid_without_a_newline_and_explains_blocked_recovery(self):
        for owner in [None, "", "bad", str(os.getpid()), "2147483647"]:
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as tmp:
                exe, _ = self.prepare(tmp, False)
                txn = Path(str(exe) + ".update")
                txn.mkdir()
                if owner is not None:
                    (txn / "owner").write_text(owner)
                result = self.install(False)
                if owner == "2147483647":
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(str(txn).encode(), result.stderr)
                    self.assertIn(b"retry", result.stderr)
                    self.assertTrue(txn.is_dir())

    def exercise(self, windows):
        for before in [(b"old", b"old sig"), (b"old", None), (None, None)]:
            for signed in (True, False):
                for failure in ("", "exe", "sig") if signed else ("", "exe"):
                    with self.subTest(before=before, signed=signed, failure=failure), tempfile.TemporaryDirectory() as tmp:
                        exe, sig = self.prepare(tmp, windows)
                        for path, data in zip((exe, sig), before):
                            if data is not None:
                                path.write_bytes(data)
                        target = {"exe": str(exe), "sig": str(sig), "": ""}[failure]
                        result = self.install(windows, target, signed)
                        self.assertEqual(result.returncode == 0, not failure, result.stderr)
                        if failure:
                            self.assertTrue((self.root / "failed").is_file(), result.stderr)
                        pair = tuple(p.read_bytes() if p.exists() else None for p in (exe, sig))
                        self.assertEqual(pair, before if failure else (b"new", b"new sig" if signed else None))
        for signed in (True, False):
            for pending in (True, False):
                with self.subTest(signed=signed, pending=pending), tempfile.TemporaryDirectory() as tmp:
                    exe, sig = self.prepare(tmp, windows)
                    txn = Path(str(exe) + ".update")
                    txn.mkdir()
                    (txn / "owner").write_text("2147483647\n")
                    (txn / "old").write_bytes(b"old")
                    (txn / ("old.minisig" if signed else "absent.minisig")).write_bytes(b"old sig")
                    if pending:
                        (txn / "pending").touch()
                    exe.write_bytes(b"new")
                    sig.write_bytes(b"new sig")
                    # Recovery must not depend on successfully downloading the next release.
                    result = self.install(windows, bad_checksum=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"checksum check failed", result.stderr)
                    self.assertEqual(exe.read_bytes(), b"old" if pending else b"new")
                    self.assertEqual(sig.read_bytes() if sig.exists() else None,
                                     (b"old sig" if signed else None) if pending else b"new sig")
                    self.assertFalse(txn.exists())

    @unittest.skipUnless(os.name == "posix", "Unix installer")
    def test_shell(self):
        self.exercise(False)

    @unittest.skipUnless(POWERSHELL, "PowerShell required")
    def test_powershell(self):
        self.exercise(True)

    @unittest.skipUnless(POWERSHELL, "PowerShell required")
    def test_powershell_reports_busy_lock_and_unowned_journal(self):
        for locked in (True, False):
            with self.subTest(locked=locked), tempfile.TemporaryDirectory() as tmp:
                exe, _ = self.prepare(tmp, True)
                txn = Path(str(exe) + ".update")
                txn.mkdir()
                result = self.install(True, lock=locked)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"another update" if locked else str(txn).encode(), result.stderr)
                self.assertIn(b"retry", result.stderr)
                self.assertTrue(txn.is_dir())


if __name__ == "__main__":
    unittest.main()
