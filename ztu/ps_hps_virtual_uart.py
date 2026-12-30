"""Virtual SWS adapters based on ZoliMax zigbee-tools test fixtures."""
STOCK = bytes(0x100000)
IMAGE = STOCK

class VirtualUART:
    """Эхо UART и ответы SWS для чтения. SPI принимает только команду READ."""

    def __init__(self, *, baudrate, **kwargs):
        self.baudrate = baudrate
        self.rts_history = []
        self.pending = bytearray()
        self.dividers = []
        self.register = None
        self.pos = 0
        self.closed = False

    @property
    def rts(self):
        return self.rts_history[-1]

    @rts.setter
    def rts(self, value):
        self.rts_history.append(value)

    def open(self):
        pass

    def close(self):
        self.closed = True

    def flush(self):
        pass

    def reset_input_buffer(self):
        self.pending.clear()

    def write(self, data):
        if self.port != "DATA":
            raise AssertionError("Данные отправлены в порт сброса")
        if bytes(data) != b"\xfe":
            self.pending.extend(data)
            return len(data)

        if self.register == 0xB2:
            value = self.dividers[-1]
        elif self.register == 0x0C:
            value = IMAGE[self.pos]
            self.pos += 1
        else:
            raise AssertionError("Неожиданный регистр чтения")
        self.pending.extend(0x80 if value & (1 << bit) else 0xFE for bit in reversed(range(8)))
        # При div=52 регистр возвращает 9 символов, но для флеш приходит лишь 8.
        if self.register == 0xB2 or self.dividers[-1] != 52:
            self.pending.append(0xFE)
        return 1

    def read(self, n):
        if len(self.pending) >= 50:
            # Эхо всей команды доступно после отправки всех её фрагментов.
            packet = bytes(int("".join("1" if v == 0x80 else "0" for v in self.pending[i+1:i+9]), 2)
                           for i in range(0, len(self.pending), 10))
            self.register = int.from_bytes(packet[1:4], "big")
            if packet[4] == 0:
                payload = packet[5:-1]
                if self.register == 0xB2:
                    self.dividers.append(payload[0])
                elif self.register == 0x0C:
                    if payload[0] != 0x03:
                        raise AssertionError("Недопустимая команда SPI")
                    self.pos = int.from_bytes(payload[1:4], "big")
                elif self.register not in (0x0D, 0xB3, 0x602):
                    raise AssertionError("Неожиданная запись в регистр")
        result = bytes(self.pending[:n])
        del self.pending[:n]
        return result

class ReadOnlyUART(VirtualUART):
    """Models only 03/05/9F/5A/35. Reject other opcodes before a transaction."""
    def __init__(self, source=STOCK, **kw):
        super().__init__(**kw)
        self.mem = source
        self.fifo = False
        self.tx = None
        self.operations = []
        self.ready = None
        self.replies = {0x9F: bytes.fromhex("c8 60 14"), 5: b"\x30", 0x35: b"\x00", 0x5A: b"SFDP"}
        self.bad_manual = False

    def command(self):
        packet = bytes(sum((b == 0x80) << (7-j) for j, b in enumerate(self.pending[i+1:i+9]))
                       for i in range(0, len(self.pending), 10))
        self.register = int.from_bytes(packet[1:4], "big")
        if packet[4] == 0x80:
            return
        payload = packet[5:-1]
        if self.register == 0xB2:
            self.dividers.append(payload[0])
        elif self.register == 0xB3:
            self.fifo = payload == b"\x80"
        elif self.register == 0x0D:
            if payload == b"\0" and self.tx is None:
                self.tx = bytearray()
                self.ready = None
            elif payload == b"\x01" and self.tx is not None:
                self.tx = None
            elif payload == b"\x0a" and self.fifo and self.ready == 0:
                pass
            else:
                raise AssertionError("Invalid chip select or automatic SPI read")
        elif self.register == 0x0C:
            if self.tx is None or (not self.fifo and len(payload) > 1):
                raise AssertionError("Data without CS/FIFO")
            if not self.tx:
                if payload[0] not in {3, 5, 0x9F, 0x5A, 0x35}:
                    raise AssertionError("Not a read command")
                self.operations.append(payload[0])
            self.tx.extend(payload)
            op = self.tx[0]
            idx = len(self.tx) - {3: 5, 0x5A: 6}.get(op, 2)
            if idx >= 0:
                if self.tx[-1] != 0:
                    raise AssertionError("Missing read clock")
                self.ready = idx
        elif self.register != 0x602:
            raise AssertionError("Unknown register")

    def read(self, n):
        if len(self.pending) >= 50:
            self.command()
        result = bytes(self.pending[:n])
        del self.pending[:n]
        return result

    def write(self, data):
        if bytes(data) != b"\xfe" or self.register != 0x0C:
            return super().write(data)
        if self.ready is None:
            raise AssertionError("Read before clock")
        op = self.tx[0]
        if op == 3:
            val = self.mem[int.from_bytes(self.tx[1:4], "big") + self.ready]
        else:
            val = self.replies[op][self.ready]
        if op == 5 and not self.fifo and self.bad_manual:
            val ^= 4
        self.ready = self.ready + 1 if self.fifo else None
        self.pending.extend(0x80 if val & (1 << bit) else 0xFE for bit in reversed(range(8)))
        self.pending.append(0xFE)
        return 1

class GD80UART(ReadOnlyUART):
    """Single-byte GD25LD80. Operations complete at CS high, no busy delay."""

    def __init__(self, source=STOCK, *, sr1=0x1e, **kwargs):
        super().__init__(source=bytearray(source), **kwargs)
        self.memory = self.mem
        self.sr1 = sr1
        self.status_history = [sr1]
        self.commands = []
        self.replies = {0x9f: b"\xc8\x60\x14", 0x5a: bytes(4), 5: bytes([sr1])}
        self.status_stuck = False

    def finish(self, txn):
        self.commands.append(txn)
        if not txn:
            raise AssertionError("Empty SPI transaction")
        op = txn[0]
        if op in (3, 5, 0x9f, 0x5a):
            prefix = {3: 4, 0x5a: 5}.get(op, 1)
            if len(txn) <= prefix or any(txn[prefix:]) or (op == 0x5a and any(txn[1:5])):
                raise AssertionError("Wrong address, dummy or read clock")
            return
        if txn == b"\x04":
            self.sr1 &= ~2
        elif txn == b"\x06":
            self.sr1 |= 2
        elif not self.sr1 & 2 or self.sr1 & 1:
            raise AssertionError("Unarmed or busy")
        elif op == 1:
            if len(txn) != 2 or txn[1] & 3 or (txn[1] ^ self.sr1) & 0xe0:
                raise AssertionError("Only BP bits may change")
            self.sr1 = self.sr1 & ~2 if self.status_stuck else txn[1]
        elif op in (0x20, 2):
            addr = int.from_bytes(txn[1:4], "big")
            data = txn[4:]
            if len(txn) < 4 or addr >= 0x30000 or self.sr1 & 0x1c:
                raise AssertionError("Protected or out of bounds")
            if op == 0x20:
                if data or addr % 4096:
                    raise AssertionError("Invalid erase")
                self.memory[addr:addr+4096] = b"\xff" * 4096
            else:
                if not 1 <= len(data) <= 128 or addr % 256 + len(data) > 256:
                    raise AssertionError("Invalid program")
                for i, value in enumerate(data):
                    self.memory[addr+i] &= value
            self.sr1 &= ~2
        else:
            raise AssertionError(f"Forbidden opcode {op:#x}")
        if self.status_history[-1] != self.sr1:
            self.status_history.append(self.sr1)
        self.replies[5] = bytes([self.sr1])

    def command(self):
        # Decode complete SWS words when the driver reads its own echo.
        buf = self.pending
        pkt = bytes(sum((v == 0x80) << (7-j) for j, v in enumerate(buf[i+1:i+9]))
                    for i in range(0, len(buf), 10))
        if len(buf) % 10 or pkt[0] != 0x5a:
            raise AssertionError("Bad SWS header")
        self.register = int.from_bytes(pkt[1:4], "big")
        if pkt[4] == 0x80:
            return
        if pkt[4] or pkt[-1] != 0xff:
            raise AssertionError("Bad SWS write")
        data = pkt[5:-1]
        if self.register == 0xb2:
            self.dividers.append(data[0])
        elif self.register == 0xb3 and data in (b"\x80", b"\0"):
            self.fifo = bool(data[0])
        elif self.register == 0x0d:
            if data == b"\0" and self.tx is None:
                self.tx, self.ready = bytearray(), None
            elif data == b"\x01" and self.tx is not None:
                txn, self.tx = bytes(self.tx), None
                self.finish(txn)
            elif not (data == b"\x0a" and self.fifo and self.ready == 0):
                raise AssertionError("Bad CS or automatic read")
        elif self.register == 0x0c:
            if self.tx is None or (not self.fifo and len(data) != 1):
                raise AssertionError("Bad CS or FIFO")
            self.tx.extend(data)
            op = self.tx[0]
            if op in (3, 5, 0x9f, 0x5a):
                idx = len(self.tx) - {3: 5, 0x5a: 6}.get(op, 2)
                if idx >= 0:
                    self.ready = idx
        elif self.register != 0x602:
            raise AssertionError(f"Unexpected register {self.register:#x}")
