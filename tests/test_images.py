import io
import struct
import unittest
import zlib
from unittest import mock

from apkcompare import images

if images.AVAILABLE:
    from PIL import Image, ImageDraw, features


def encode(image, fmt="PNG", **kwargs):
    stream = io.BytesIO()
    image.save(stream, format=fmt, **kwargs)
    return stream.getvalue()


def sample():
    image = Image.new("RGB", (128, 128), "#e5ebf2")
    draw = ImageDraw.Draw(image)
    draw.rectangle((32, 16, 112, 112), fill="#b130c2")
    draw.ellipse((16, 16, 64, 64), fill="#7ac309")
    return image


class OptionalImagesTests(unittest.TestCase):
    def test_unavailable(self):
        with mock.patch.object(images, "AVAILABLE", False):
            self.assertIsNone(images.fingerprint(b"ignored"))
            self.assertEqual(images.match_images({"a": None}, {"b": None}), [])


@unittest.skipUnless(images.AVAILABLE, "optional Pillow dependency")
class PerceptualTests(unittest.TestCase):
    def test_rename_recompression_and_sorting(self):
        photo = sample()
        png = images.fingerprint(encode(photo))
        jpg = images.fingerprint(encode(photo, "JPEG", quality=72))
        self.assertIsNotNone(png)
        self.assertIsNotNone(jpg)
        for fmt in (["JPEG", "WEBP"] if features.check("webp") else ["JPEG"]):
            with self.subTest(fmt=fmt):
                other = images.fingerprint(encode(photo, fmt, quality=82))
                matches = images.match_images({"old.png": png}, {"new": other})
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0][:2], ("old.png", "new"))
                self.assertGreater(matches[0][2], .98)
                self.assertLessEqual(matches[0][2], 1)
        a = {"a": png, "b": jpg, "c": None}
        b = {"z": jpg, "x": images.fingerprint(encode(photo, "JPEG", quality=93))}
        self.assertEqual([m[:2] for m in images.match_images(a, b)], [("b", "z"), ("a", "x")])

    def test_one_to_one_and_duplicate_ties(self):
        png = images.fingerprint(encode(sample()))
        a = {"second": png, "first": png, "third": png}
        b = {"y": png, "x": png}
        self.assertEqual(images.match_images(a, b), [("first", "x", 1.0), ("second", "y", 1.0)])

    def test_rejects_different_shape_color_and_aspect(self):
        photo = sample()
        changed = photo.copy()
        ImageDraw.Draw(changed).rectangle((40, 70, 105, 103), fill="blue")
        png = images.fingerprint(encode(photo))
        for im in (changed, photo.rotate(90), photo.resize((192, 128))):
            other = images.fingerprint(encode(im))
            self.assertIsNotNone(other)
            self.assertEqual(images.match_images({"a": png}, {"b": other}), [])

    def test_alpha_and_blank_images(self):
        im = Image.new("RGBA", (96, 96), (100, 87, 3, 0))
        self.assertIsNone(images.fingerprint(encode(im)))
        self.assertIsNone(images.fingerprint(encode(Image.new("RGB", (96, 96), "white"))))
        im.paste((0, 0, 0, 255), (10, 20, 70, 80))
        logo = images.fingerprint(encode(im))
        self.assertIsNotNone(logo)
        im.paste((255, 255, 255, 0), (0, 0, 10, 10))
        self.assertEqual(logo, images.fingerprint(encode(im)))

    def test_animation_corruption_size_limits(self):
        im = sample()
        animation = encode(im, save_all=True, append_images=[im.rotate(180)], duration=200)
        self.assertIsNone(images.fingerprint(animation))
        self.assertIsNone(images.fingerprint(b"not an image"))
        self.assertIsNone(images.fingerprint(encode(im)[:100]))
        self.assertIsNone(images.fingerprint(encode(im.resize((4, 4)))))
        self.assertIsNone(images.fingerprint(encode(im) + bytes(4 * 1024 * 1024)))

        # Rewrite just the IHDR and checksum to simulate a bomb without making one.
        for width in (2049, 50000):
            data = bytearray(encode(im))
            data[16:24] = struct.pack(">II", width, width)
            data[29:33] = struct.pack(">I", zlib.crc32(data[12:29]))
            with mock.patch.object(Image.Image, "convert", side_effect=AssertionError):
                self.assertIsNone(images.fingerprint(bytes(data)))
