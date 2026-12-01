"""Offline contracts for supplying several SSH login keys to the ssh payload."""

import base64
import contextlib
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from classe100x import __main__ as cli
from classe100x.firmware import FirmwareError
from classe100x.payload import Context
from classe100x.wireless_image import check_authorized_keys, facts


def ecdsa(marker):
    fields = (b"ecdsa-sha2-nistp256", b"nistp256", b"\x04" + bytes([marker]) * 64)
    blob = b"".join(struct.pack(">I", len(x)) + x for x in fields)
    return fields[0] + b" " + base64.b64encode(blob)


def rsa(marker, modulus_bytes=256):
    fields = (b"ssh-rsa", b"\x01\x00\x01", bytes([marker]) * modulus_bytes)
    blob = b"".join(struct.pack(">I", len(x)) + x for x in fields)
    return fields[0] + b" " + base64.b64encode(blob)


SSH = facts("ssh")


class PublicKeysTests(unittest.TestCase):
    def test_several_keys_are_normalized_deduplicated_and_ordered(self):
        data = (b"# laptop\n" + ecdsa(1) + b" alice@laptop\n\n  " + rsa(2) + b" bob\n"
                + ecdsa(1) + b" duplicate-with-other-comment\n")
        self.assertEqual(SSH["public_keys"](data), [(ecdsa(1) + b"\n", "ecdsa-sha2-nistp256"),
                                                     (rsa(2) + b"\n", "ssh-rsa")])
        # Alternate unused Base64 padding bits encode the same RSA blob.
        key = rsa(2, modulus_bytes=255)
        self.assertTrue(key.endswith(b"Ag=="))
        alternate = key[:-4] + b"Ah=="
        self.assertEqual(SSH["public_keys"](key + b"\n" + alternate), [(key + b"\n", "ssh-rsa")])

    def test_empty_unsupported_malformed_or_excessive_input_is_rejected(self):
        for data in (b"", b"\n# only a comment\n", ecdsa(1) + b"\nssh-ed25519 AAAA\n",
                     ecdsa(1) + b"\necdsa-sha2-nistp256 bm90LWEta2V5\n",
                     b"\n".join(ecdsa(i) for i in range(SSH["MAX_PUBLIC_KEYS"] + 1))):
            with self.subTest(data=data[:40]), self.assertRaises(FirmwareError):
                SSH["public_keys"](data)
        self.assertEqual(len(SSH["public_keys"](b"\n".join(ecdsa(i) for i in range(SSH["MAX_PUBLIC_KEYS"])))),
                         SSH["MAX_PUBLIC_KEYS"])
        with self.assertRaisesRegex(FirmwareError, "too long for stock Dropbear"):
            SSH["public_keys"](rsa(1, modulus_bytes=3200))

    def test_single_key_helper_keeps_its_exactly_one_contract(self):
        self.assertEqual(SSH["public_key"](ecdsa(1) + b" comment\n"), (ecdsa(1) + b"\n", "ecdsa-sha2-nistp256"))
        with self.assertRaises(FirmwareError):
            SSH["public_key"](ecdsa(1) + b"\n" + ecdsa(2) + b"\n")

    def test_destination_matches_any_readable_authorized_key(self):
        credentials = Mock()
        credentials.public_keys.return_value = {rsa(2).decode()}
        key_line = (rsa(2) + b" #").ljust(4199, b"x")
        check_authorized_keys(ecdsa(1) + b"\n" + key_line + b"\n", credentials)
        overlong = key_line + b"x\n"
        with self.assertRaisesRegex(FirmwareError, "does not authorize"):
            check_authorized_keys(ecdsa(1) + b"\n" + overlong, credentials)
        check_authorized_keys(overlong + rsa(2) + b"\n", credentials)
        self.assertEqual(SSH["public_keys"](overlong), [(rsa(2) + b"\n", "ssh-rsa")])


class InputPathsTests(unittest.TestCase):
    def context(self, value):
        context = Context.__new__(Context)
        context.data = {"input_base": "/base"}
        context.inputs = {"public_key": value}
        return context

    def test_one_path_or_a_nonempty_list_of_paths(self):
        self.assertEqual(self.context("a.pub").input_paths("public_key"), [Path("/base/a.pub").resolve()])
        self.assertEqual(self.context(["/x/a.pub", "b.pub"]).input_paths("public_key"),
                         [Path("/x/a.pub").resolve(), Path("/base/b.pub").resolve()])
        for value in ([], ["a", 1], 3, None):
            with self.subTest(value=value), self.assertRaises(FirmwareError):
                self.context(value).input_paths("public_key")


class BuildCliTests(unittest.TestCase):
    def run_build(self, *keys):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(contextlib.chdir(directory))
        (directory / "stock.fwz").write_bytes(b"synthetic")
        arguments = ["build-fw", "stock.fwz", "--payload", "ssh", "--output", "out.fwz"]
        for name in keys:
            arguments += ["--ssh-public-key", name]
        with (patch("classe100x.builder.build", return_value={}) as build,
              patch("classe100x.builder.resolve_payload", side_effect=lambda p: p),
              patch.object(sys, "argv", ["classe100x", *arguments]),
              patch.object(os, "geteuid", return_value=1000),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())):
            cli.main()
        return build.call_args.kwargs["inputs"]["ssh"]["public_key"], directory.resolve()

    def test_one_key_stays_a_single_path(self):
        value, directory = self.run_build("a.pub")
        self.assertEqual(value, str(directory / "a.pub"))

    def test_repeated_option_becomes_an_ordered_list(self):
        value, directory = self.run_build("a.pub", "b.pub")
        self.assertEqual(value, [str(directory / "a.pub"), str(directory / "b.pub")])


if __name__ == "__main__":
    unittest.main()
