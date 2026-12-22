"""The few words of the GDB remote protocol that the tests need."""
import socket


class Gdb:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), 10)

    def ask(self, packet):
        self.s.sendall(b"$" + packet.encode() + b"#%02x" % (sum(packet.encode()) % 256))
        got = b""
        while b"#" not in got or len(got.rpartition(b"#")[2]) < 2:
            got += self.s.recv(65536)
        self.s.sendall(b"+")
        return got.partition(b"$")[2].rpartition(b"#")[0].decode()

    def registers(self):
        """rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rip"""
        raw = bytes.fromhex(self.ask("g")[:17 * 16])
        return [int.from_bytes(raw[i:i + 8], "little") for i in range(0, len(raw), 8)]

    def jump(self, address):
        values = self.ask("g")
        return self.ask("G" + values[:16 * 16] + address.to_bytes(8, "little").hex() + values[17 * 16:])

    def go(self):
        self.s.sendall(b"$c#63")

    def halt(self):
        self.s.sendall(b"\x03")
        self.s.recv(4096)
        self.s.sendall(b"+")
