import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
VERSION = b'{"protocol":1,"version":"21.0.0"}\n'
INVALID_ARGUMENTS = '{"protocol":1,"error":{"code":"invalid_arguments","message":%s}}\n'


def error_line(code, message):
    return (json.dumps({"error": {"code": code, "message": message}, "protocol": 1},
                       ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


class ContractTests:
    @classmethod
    def setUpClass(cls):
        selected = os.environ.get("TEST_CLI_LANGUAGE")
        if selected not in (None, "none", "go"):
            raise RuntimeError("TEST_CLI_LANGUAGE must be none or go for this repository")
        if selected == "none":
            raise unittest.SkipTest("CLI toolchains disabled by TEST_CLI_LANGUAGE=none")
        config = json.loads((ROOT / "template.json").read_text(encoding="utf-8"))
        if not config.get("initialized"):
            raise RuntimeError("initialize the destination before running CLI tests")
        if config.get("language") != "go":
            raise unittest.SkipTest("initialized template selects " + str(config.get("language")))
        original = ROOT / "cli"
        if not original.is_dir():
            raise RuntimeError("missing CLI source directory: " + str(original))
        if shutil.which("go") is None:
            if selected is not None:
                raise RuntimeError("selected Go toolchain unavailable")
            raise unittest.SkipTest("unavailable toolchain: go")
        scratch = tempfile.TemporaryDirectory(prefix=".cli-test path ", dir=Path(__file__).parent)
        cls.addClassCleanup(scratch.cleanup)
        root = Path(scratch.name)
        source = root / "source"
        shutil.copytree(original, source)
        executable_name = config["cli"] + (".exe" if os.name == "nt" else "")
        execution_directory = root / "executables with spaces"
        execution_directory.mkdir()
        cls.executable = execution_directory / executable_name
        environment = os.environ.copy()
        environment.pop("GOOS", None)
        environment.pop("GOARCH", None)
        environment["CGO_ENABLED"] = "0"
        environment.update(
            GOCACHE=str(root / "go-cache"),
            GOPATH=str(root / "go-path"),
            GOTOOLCHAIN="local",
            GOPROXY="off",
            GOSUMDB="off",
        )
        command = ["go", "build", "-mod=vendor", "-o", str(cls.executable), "."]
        result = subprocess.run(command, cwd=source, env=environment,
                                capture_output=True, text=True, timeout=180)
        if result.returncode != 0:
            raise RuntimeError("Go CLI build failed: " + result.stderr)

    def assert_result(self, arguments, status, stdout, stderr):
        result = subprocess.run(
            [os.fspath(self.executable), *arguments], capture_output=True, timeout=20
        )
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stdout, stdout)
        self.assertEqual(result.stderr, stderr)

    def test_version(self):
        self.assert_result(["--version"], 0, VERSION, b"")

    def test_verify_trusted(self):
        result = subprocess.run(
            [os.fspath(self.executable), "verify", "--in", str(FIXTURES / "signed.xml"),
             "--roots", str(FIXTURES / "cert.pem")],
            capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["protocol"], 1)
        self.assertEqual(payload["verdict"], "valid")
        self.assertEqual(payload["signatures"][0]["signer"], "CN=XAdES Test Signer,O=miyako")
        self.assertEqual(payload["signatures"][0]["signingTime"], "2024-01-15T10:30:00Z")

    def test_tampered_is_invalid_not_an_error(self):
        result = subprocess.run(
            [os.fspath(self.executable), "verify", "--in", str(FIXTURES / "tampered.xml"),
             "--roots", str(FIXTURES / "cert.pem")],
            capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "invalid")
        self.assertEqual(payload["signatures"][0]["subIndication"], "HASH_FAILURE")

    def test_without_roots_is_unverified(self):
        result = subprocess.run(
            [os.fspath(self.executable), "verify", "--in", str(FIXTURES / "signed.xml")],
            capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verdict"], "unverified")

    def test_tamper_changes_verdict(self):
        with tempfile.TemporaryDirectory() as scratch:
            signed = Path(scratch) / "signed.xml"
            signed.write_bytes((FIXTURES / "signed.xml").read_bytes())
            text = signed.read_text(encoding="utf-8").replace("100.00", "1000.00", 1)
            signed.write_text(text, encoding="utf-8")
            result = subprocess.run(
                [os.fspath(self.executable), "verify", "--in", str(signed),
                 "--roots", str(FIXTURES / "cert.pem")],
                capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["verdict"], "invalid")

    def test_sign_then_verify_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            invoice = scratch / "invoice.xml"
            invoice.write_bytes((FIXTURES / "invoice.xml").read_bytes())
            output = scratch / "signed.xml"
            command = [os.fspath(self.executable), "sign", "--in", str(invoice),
                       "--out", str(output), "--p12", str(FIXTURES / "signer.p12"),
                       "--password-stdin", "--level", "B-B"]
            result = subprocess.run(command, input=b"test-password\n",
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["level"], "B-B")
            self.assertEqual(payload["signer"], "CN=XAdES Test Signer,O=miyako")
            self.assertTrue(output.is_file())
            verify = subprocess.run(
                [os.fspath(self.executable), "verify", "--in", str(output),
                 "--roots", str(FIXTURES / "cert.pem")],
                capture_output=True, timeout=20)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertEqual(json.loads(verify.stdout)["verdict"], "valid")
            repeat = subprocess.run(command, input=b"test-password\n",
                                    capture_output=True, timeout=20)
            self.assertEqual(repeat.returncode, 1)
            self.assertEqual(json.loads(repeat.stderr)["error"]["code"], "output_exists")
            signed_input = scratch / "resigned.xml"
            resign = subprocess.run(
                [os.fspath(self.executable), "sign", "--in", str(output),
                 "--out", str(signed_input), "--p12", str(FIXTURES / "signer.p12"),
                 "--password-stdin"], input=b"test-password\n",
                capture_output=True, timeout=20)
            self.assertEqual(resign.returncode, 1)
            self.assertEqual(json.loads(resign.stderr)["error"]["code"], "already_signed")
            self.assertFalse(signed_input.exists())

    def test_wrong_password(self):
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "signed.xml"
            result = subprocess.run(
                [os.fspath(self.executable), "sign", "--in", str(FIXTURES / "invoice.xml"),
                 "--out", str(output), "--p12", str(FIXTURES / "signer.p12"),
                 "--password-stdin"],
                input=b"not-the-password\n", capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stderr)["error"]["code"], "bad_certificate")
            self.assertFalse(output.exists())

    def test_prepare_returns_digest(self):
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "prepared.xml"
            result = subprocess.run(
                [os.fspath(self.executable), "prepare", "--in", str(FIXTURES / "invoice.xml"),
                 "--out", str(output), "--cert", str(FIXTURES / "cert.pem"),
                 "--signing-time", "2024-01-15T10:30:00Z"],
                capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["digestAlgorithm"], "SHA-256")
            self.assertEqual(payload["signatureMethod"],
                             "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
            import base64
            self.assertEqual(len(base64.b64decode(payload["digest"])), 32)
            self.assertTrue(output.is_file())

    def test_invalid_arguments(self):
        cases = [
            [],
            ["unknown"],
            ["verify"],
            ["sign", "--in", str(FIXTURES / "invoice.xml")],
            ["sign", "--in", str(FIXTURES / "invoice.xml"), "--out", "/tmp/x.xml",
             "--p12", str(FIXTURES / "signer.p12"), "--level", "B-LT"],
            ["sign", "--in", str(FIXTURES / "invoice.xml"), "--out", "/tmp/x.xml",
             "--p12", str(FIXTURES / "signer.p12"), "--level", "B-T"],
        ]
        messages = [
            "expected: sign|verify|extend|prepare|finalize|--version",
            "unknown, missing or stray argument (--in is required)",
            "unknown, missing or stray argument (--in is required)",
            "--out is required",
            "--level must be B-B or B-T",
            "--tsa URL is required for a timestamp",
        ]
        for arguments, message in zip(cases, messages):
            with self.subTest(arguments=arguments):
                self.assert_result(arguments, 2, b"",
                                   error_line("invalid_arguments", message))

    def test_missing_input_file(self):
        result = subprocess.run(
            [os.fspath(self.executable), "verify", "--in", "does-not-exist.xml"],
            capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)["error"]["code"], "cannot_read_input")

    def test_invalid_xml(self):
        with tempfile.TemporaryDirectory() as scratch:
            broken = Path(scratch) / "broken.xml"
            broken.write_text("<root><open></root>", encoding="utf-8")
            result = subprocess.run(
                [os.fspath(self.executable), "verify", "--in", str(broken)],
                capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stderr)["error"]["code"], "invalid_xml")


class GoCLI(ContractTests, unittest.TestCase):
    language = "go"


if __name__ == "__main__":
    unittest.main()
