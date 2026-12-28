import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from apkcompare import manifest


_TEXT = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
          package="io.example.app" android:versionName="2.0" android:versionCode="12">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="35"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission-sdk-23 android:name="io.permission.A"/>
  <queries><intent><data android:scheme="not-receivable"/></intent></queries>
  <application android:label="Demo">
    <activity android:name="io.example.app.Home">
      <intent-filter><data android:scheme="demo"/></intent-filter>
    </activity>
    <activity-alias android:name=".Main"/>
    <service android:name="Sync"/>
    <provider android:name="io.example.app2.Other"/>
    <receiver android:name=".Foo"/>
  </application>
</manifest>"""


def _binary(utf8=False):
    # Minimal Android binary XML, with both reference and integer value types.
    words = ["manifest", "package", "io.test", "versionCode", "application", "label"]
    data, offsets = b"", b""
    for word in words:
        offsets += struct.pack("<I", len(data))
        if utf8:
            data += bytes([len(word)] * 2) + word.encode() + b"\0"
        else:
            data += struct.pack("<H", len(word)) + word.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + len(offsets)
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(data), len(words), 0,
                       0x100 if utf8 else 0, start, 0) + offsets + data
    none = 0xFFFFFFFF

    def element(name, attrs, content=b""):
        payload = b"".join(struct.pack("<IIIHBBI", none, key, none, 8, 0, typ, value)
                           for key, typ, value in attrs)
        begin = struct.pack("<HHIIIIIHHHHHH", 0x102, 16, 36 + len(payload), 1, none, none,
                            name, 20, 20, len(attrs), 0, 0, 0)
        return begin + payload + content + struct.pack("<HHIIIII", 0x103, 16, 24, 1, none, none, name)

    app = element(4, [(5, 1, 0x7f010000)])
    body = pool + element(0, [(1, 3, 2), (3, 0x10, 13)], app)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


class ManifestTests(unittest.TestCase):
    @patch.object(manifest, "_tool", return_value=None)
    def test_text_manifest_understands_relative_names_and_queries(self, _):
        result = manifest.inspect_apk(Path("unopened.apk"), _TEXT)
        self.assertEqual(result["package"], "io.example.app")
        self.assertEqual(result["version_code"], "12")
        self.assertEqual(result["target_sdk"], "35")
        self.assertEqual(result["permissions"], {"android.permission.CAMERA", "io.permission.A"})
        self.assertEqual(result["schemes"], {"demo"})
        self.assertEqual(result["components"], {
            "activity:.Home", "activity-alias:.Main", "service:.Sync",
            "provider:io.example.app2.Other", "receiver:.Foo"})
        self.assertFalse(result["certs"])
        self.assertTrue(any("apksigner" in warning for warning in result["warnings"]))

    @patch.object(manifest, "_tool", return_value=None)
    def test_binary_manifest_without_sdk(self, _):
        for utf8 in (False, True):
            result = manifest.inspect_apk(Path("unopened.apk"), _binary(utf8))
            self.assertEqual(result["package"], "io.test")
            self.assertEqual(result["version_code"], "13")
            self.assertEqual(result["label"], "")

    @patch.object(manifest, "_tool", return_value=None)
    def test_split_manifest(self, _):
        xml = _TEXT.replace(b"<manifest ", b'<manifest split="arm" android:isSplitRequired="true" ')
        result = manifest.inspect_apk(Path("unused.apk"), xml)
        self.assertEqual(result["split"], "arm")
        self.assertTrue(result["requires_splits"])

    @patch.object(manifest, "_tool", side_effect=lambda name: name)
    def test_verified_signers_and_default_values_only(self, _):
        res = '''    resource 0x7f010000 string/title
      () "演示"
      (en) "Demo"
    resource 0x7f020000 drawable/icon
      () (file) res/a.png type=PNG
    resource 0x7f010001 string/only_localized
      (en) "Unused"
'''
        signer = ("Signer #1 certificate DN: CN=Android Debug\n"
                  "Signer #1 certificate SHA-256 digest: " + "a" * 64 + "\n"
                  "Signer #1 public key SHA-256 digest: " + "b" * 64 + "\n"
                  "Source Stamp Signer certificate SHA-256 digest: " + "c" * 64)
        with patch.object(manifest, "_run", side_effect=[res, signer]):
            result = manifest.inspect_apk(Path("example.apk"), _binary())
        self.assertEqual(result["resources"], {"title": "演示"})
        self.assertEqual(result["resource_names"], {"string/title", "drawable/icon", "string/only_localized"})
        self.assertEqual(result["label"], "演示")
        self.assertEqual(result["certs"], {"a" * 64})
        self.assertTrue(result["debug_signer"])

    @patch.object(manifest, "_tool", return_value="fake")
    @patch.object(manifest, "_run", side_effect=ValueError)
    def test_verification_failure_is_not_a_cert(self, *_):
        result = manifest.inspect_apk(Path("fake.apk"), _TEXT)
        self.assertFalse(result["certs"])
        self.assertTrue(result["warnings"])

    @patch.object(manifest, "_tool", return_value=None)
    def test_rejects_malformed_manifest_without_crashing(self, _):
        for data in (b"", _binary()[:-1], b"\x03\0", b"<manifest/>",
                     b'<!DOCTYPE manifest [<!ENTITY a "abc">]><manifest package="&a;"/>'):
            result = manifest.inspect_apk(Path("fake.apk"), data)
            self.assertEqual(result["package"], "")
            self.assertTrue(any("Manifest" in warning for warning in result["warnings"]))
