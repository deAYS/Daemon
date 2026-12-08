import base64
import json
import struct
import unittest

from breach import exif
from breach.daemons import Identity, check_filename, scan_file, scan_text

# Built from pieces so the repo never holds a string that looks like a real token.
GITHUB = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS = "AK" + "IA" + "Z7Q2R4T6Y8U1I3O5"
STRIPE = "sk" + "_live_" + "Xq81LmZp02RtYb77Nc4Kd9We"
DISCORD = "M" + "TA5ODc2NTQzMjEwOTg3NjU0" + ".Gx7Pq2." + "Qw8Er5Ty2Ui7Op4As1Df9Gh3Jk6Lz0Xc"
KEY_BLOCK = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA" + "q8W2xZpL4mT9vR7yK3nB6dF1hJ0sU5eG"

NOBODY = Identity()


def jwt(payload):
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return part({"alg": "HS256"}) + "." + part(payload) + "." + "c2lnbmF0dXJlLXNpZ25hdHVyZQ"


def rules(hits):
    return {hit.rule for hit in hits}


def jpeg_with_gps(lat=(52, 22, 12), lon=(4, 53, 42)):
    ifd0 = struct.pack("<H", 1) + struct.pack("<HHII", 0x8825, 4, 1, 26) + struct.pack("<I", 0)
    gps = struct.pack("<H", 4)
    for tag, kind, count, value in ((1, 2, 2, b"N\0\0\0"), (2, 5, 3, 80), (3, 2, 2, b"E\0\0\0"), (4, 5, 3, 104)):
        gps += struct.pack("<HHI", tag, kind, count)
        gps += value if isinstance(value, bytes) else struct.pack("<I", value)
    gps += struct.pack("<I", 0)
    numbers = b"".join(struct.pack("<II", v, 1) for v in (*lat, *lon))
    tiff = b"II*\0" + struct.pack("<I", 8) + ifd0 + gps + numbers
    app1 = b"Exif\0\0" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xda" + b"\0" * 8 + b"\xff\xd9"


class TokenTests(unittest.TestCase):
    def test_finds_tokens(self):
        text = f"a = '{GITHUB}'\nb = {AWS}\nc: {STRIPE}\nd={DISCORD}\n{KEY_BLOCK}\n"
        found = rules(scan_text(text, NOBODY))
        self.assertTrue({"github-token", "aws-key", "stripe-key", "discord-token", "private-key"} <= found)

    def test_secret_is_masked(self):
        hit = [h for h in scan_text(GITHUB, NOBODY) if h.rule == "github-token"][0]
        self.assertNotIn(GITHUB[8:], hit.shown)
        self.assertEqual(hit.line, 1)

    def test_line_numbers(self):
        hit = scan_text("x\ny\n" + AWS, NOBODY)[0]
        self.assertEqual(hit.line, 3)

    def test_placeholders_are_ignored(self):
        text = ('password = "changeme123"\n'
                "key = AKIAIOSFODNN7EXAMPLE\n"
                "url = postgres://user:password@localhost/db\n"
                'token: "${GITHUB_TOKEN}"\n')
        self.assertEqual([h for h in scan_text(text, NOBODY) if h.daemon == "ICEPICK"], [])

    def test_fixture_tokens_are_ignored(self):
        text = ("gh" + "p_abcdefghijklmnopqrstuvwxyz0123456789\n"
                "-----BEGIN " + "OPENSSH PRIVATE KEY-----\", \"a private key\"\n"
                "gh" + "o_16C7e42F292c6912E7710c838347Ae178B4a\n")
        self.assertEqual(scan_text(text, NOBODY), [])

    def test_key_header_is_shown_without_body(self):
        hit = [h for h in scan_text(KEY_BLOCK, NOBODY) if h.rule == "private-key"][0]
        self.assertEqual(hit.shown, "-----BEGIN " + "RSA PRIVATE KEY-----")

    def test_token_in_assignment_counted_once(self):
        self.assertEqual(rules(scan_text(f'token = "{GITHUB}"', NOBODY)), {"github-token"})

    def test_real_looking_password(self):
        found = rules(scan_text('DB_PASSWORD = "Tr0ub4dor&3xK"', NOBODY))
        self.assertIn("hardcoded-secret", found)

    def test_password_in_url_is_masked(self):
        hits = scan_text("postgres://app:" + "Hq7xWm2Lp9" + "@db.example.org/main", NOBODY)
        hit = [h for h in hits if h.rule == "url-password"][0]
        self.assertNotIn("Hq7xWm2Lp9", hit.shown)

    def test_supabase_roles(self):
        self.assertEqual(rules(scan_text(jwt({"role": "anon"}), NOBODY)), set())
        self.assertIn("supabase-service-role", rules(scan_text(jwt({"role": "service_role"}), NOBODY)))


class DatamineTests(unittest.TestCase):
    def test_home_path_with_your_name(self):
        hits = scan_text(r"open('C:\Users\alice9\proj\a.txt')", Identity(username="Alice9"))
        self.assertEqual([(h.rule, h.severity, h.value) for h in hits], [("home-path", "medium", "alice9")])

    def test_home_path_with_other_name_is_low(self):
        hits = scan_text(r"'C:\\Users\\bob\\a.txt' C:\Users\x\b", NOBODY)
        self.assertEqual([(h.rule, h.severity, h.value) for h in hits], [("home-path-other", "low", "bob")])

    def test_generic_home_paths_are_ignored(self):
        self.assertEqual(scan_text("C:/Users/Public/x /home/runner/work /Users/Shared", NOBODY), [])

    def test_identity_not_counted_twice(self):
        me = Identity(username="alice9")
        hits = scan_text("by alice9\npath /home/alice9/x", me)
        self.assertEqual(sorted(h.rule for h in hits), ["home-path", "os-username"])

    def test_identity_needs_word_boundary(self):
        self.assertEqual(scan_text("malice99", Identity(username="alice9")), [])

    def test_private_ip(self):
        self.assertEqual(rules(scan_text("host 192.168.1.20", NOBODY)), {"private-ip"})


class FileTests(unittest.TestCase):
    def test_env_files(self):
        self.assertEqual(check_filename("app/.env")[0].severity, "high")
        self.assertEqual(check_filename(".env.local")[0].rule, "env-file")
        self.assertEqual(check_filename(".env.example"), [])

    def test_ssh_keys(self):
        self.assertEqual(check_filename("keys/id_rsa")[0].severity, "critical")
        self.assertEqual(check_filename("keys/id_rsa.pub"), [])

    def test_photo_gps(self):
        data = jpeg_with_gps()
        lat, lon = exif.read_photo_metadata(data)["gps"]
        self.assertAlmostEqual(lat, 52.37, places=2)
        self.assertAlmostEqual(lon, 4.895, places=2)
        hits = scan_file("img/cat.jpg", data, NOBODY)
        self.assertEqual([(h.rule, h.severity) for h in hits], [("photo-gps", "high")])

    def test_broken_photo(self):
        self.assertEqual(exif.read_photo_metadata(b"\xff\xd8\xff\xe1\x00"), {})
        self.assertEqual(scan_file("a.png", b"\x89PNG\r\n\x1a\n", NOBODY), [])

    def test_guessed_secret_in_test_file_is_low(self):
        data = b'DB_PASSWORD = "Tr0ub4dor&3xK"\n' + GITHUB.encode()
        severities = {h.rule: h.severity for h in scan_file("src/db.test.ts", data, NOBODY)}
        self.assertEqual(severities, {"hardcoded-secret": "low", "github-token": "critical"})
        self.assertEqual(scan_file("src/db.ts", data, NOBODY)[0].severity, "critical")

    def test_binary_skips_text_rules(self):
        self.assertEqual(scan_file("a.bin", b"\0" + AWS.encode(), NOBODY), [])


if __name__ == "__main__":
    unittest.main()
