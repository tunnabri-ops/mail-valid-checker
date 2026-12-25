import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_mail


class FakeSmtpServer(threading.Thread):
    """Minimal SMTP server for testing the probe without a real mailbox.

    mode: 'accept_one' (only real@example.com), 'catch_all', 'reject_all'
    """

    def __init__(self, mode):
        super().__init__(daemon=True)
        self.mode = mode
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]

    def run(self):
        conn, _ = self.sock.accept()
        stream = conn.makefile("rwb", buffering=0)
        stream.write(b"220 fake.local ESMTP\r\n")
        while True:
            line = stream.readline()
            if not line:
                break
            command = line.decode("utf-8", "replace").strip().upper()
            if command.startswith(("EHLO", "HELO")):
                stream.write(b"250 fake.local\r\n")
            elif command.startswith("MAIL FROM"):
                stream.write(b"250 OK\r\n")
            elif command.startswith("RCPT TO"):
                if self.mode == "catch_all":
                    stream.write(b"250 OK\r\n")
                elif self.mode == "accept_one" and "real@example.com" in command.lower():
                    stream.write(b"250 OK\r\n")
                else:
                    stream.write(b"550 No such user\r\n")
            elif command.startswith("RSET"):
                stream.write(b"250 OK\r\n")
            elif command.startswith("QUIT"):
                stream.write(b"221 Bye\r\n")
                break
            else:
                stream.write(b"250 OK\r\n")
        conn.close()
        self.sock.close()


class SyntaxTests(unittest.TestCase):
    def test_good(self):
        _, _, domain, reasons = check_mail.check_syntax("first.last+tag@sub.company.co.uk")
        self.assertEqual(reasons, [])
        self.assertEqual(domain, "sub.company.co.uk")

    def test_bad(self):
        cases = {
            "": "empty",
            "not-an-email": "missing_at",
            "a@b@c.com": "multiple_at",
            "@gmail.com": "local_empty",
            "na..me@gmail.com": "local_double_dot",
            "name@gmail": "domain_no_dot",
            "name@gmail.c": "tld_invalid",
        }
        for email, reason in cases.items():
            _, _, _, reasons = check_mail.check_syntax(email)
            self.assertIn(reason, reasons, email)


class BulkTests(unittest.TestCase):
    def test_parse_bulk(self):
        emails, duplicates = check_mail.parse_bulk(
            'a@gmail.com, b@yahoo.com\na@gmail.com; "c@x.io"')
        self.assertEqual(emails, ["a@gmail.com", "b@yahoo.com", "c@x.io"])
        self.assertEqual(duplicates, 1)


class SmtpProbeTests(unittest.TestCase):
    def probe(self, mode, email):
        server = FakeSmtpServer(mode)
        server.start()
        return check_mail.smtp_probe(
            email, "127.0.0.1", timeout=5, port=server.port)

    def test_accepted_mailbox(self):
        self.assertEqual(
            self.probe("accept_one", "real@example.com"), "accepted")

    def test_rejected_mailbox(self):
        self.assertEqual(
            self.probe("accept_one", "ghost@example.com"), "rejected")

    def test_catch_all_domain(self):
        self.assertEqual(
            self.probe("catch_all", "anyone@example.com"), "catch_all")

    def test_unreachable_server_is_unknown(self):
        self.assertEqual(
            check_mail.smtp_probe("a@example.com", "127.0.0.1",
                                  timeout=2, port=1),
            "unknown")


if __name__ == "__main__":
    unittest.main()
