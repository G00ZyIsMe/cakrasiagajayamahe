import unittest
from unittest.mock import patch

from .main import execution_guard
from .trace import parse_trace


class DynamicTests(unittest.TestCase):
    def test_network_process_and_write_attempts(self):
        stage = parse_trace('\n'.join([
            '10 socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3',
            '10 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH',
            '10 openat(AT_FDCWD, "/etc/cron.d/test", O_WRONLY|O_CREAT, 0600) = -1 EROFS',
            '10 clone(child_stack=NULL, flags=SIGCHLD) = 11',
            '11 execve("/bin/true", ["/bin/true"], 0x0) = 0',
        ]))
        self.assertEqual(stage["parsed_syscalls"], 5)
        self.assertEqual(stage["network_attempts"][0]["proto"], "udp")
        self.assertEqual(stage["dns_attempts"][0]["addr"], "192.0.2.1")
        self.assertEqual(stage["persistence_paths"], ["/etc/cron.d/test"])
        self.assertIn({"pid": 11, "parent_pid": 10}, stage["processes"])

    def test_bounded_and_resumed_calls(self):
        stage = parse_trace('10 read(0, <unfinished ...>\n10 <... read resumed>"a", 1) = 1\n' +
                            '10 write(1, "x", 1) = 1\n' * 6000)
        self.assertEqual(stage["syscalls"]["read"], 1)
        self.assertEqual(stage["parsed_syscalls"], 5000)
        self.assertTrue(stage["truncated"])

    def test_architecture_guard(self):
        data = bytearray(64)
        data[:6] = b"\x7fELF\x02\x01"
        data[16:18] = (2).to_bytes(2, "little")
        data[18:20] = (62).to_bytes(2, "little")
        data[24] = 1
        with patch("platform.machine", return_value="x86_64"):
            self.assertEqual(execution_guard(bytes(data)), "")
        with patch("platform.machine", return_value="aarch64"):
            self.assertIn("foreign", execution_guard(bytes(data)))
        self.assertIn("ELF", execution_guard(b"hello"))


if __name__ == "__main__":
    unittest.main()
