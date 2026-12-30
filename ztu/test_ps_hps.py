"""Offline: isolated virtual UART and synthetic flash. No access to physical COM ports."""
import binascii
import io
import unittest
from contextlib import redirect_stdout, ExitStack, contextmanager
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import serial

import ps_hps_probe as lab
import ps_hps_write as w
from ps_hps_virtual_uart import GD80UART, ReadOnlyUART

S = w.S
P = w.P
BLANK = w.BLANK


def synthetic_stock():
    data = bytearray(bytes(range(255,-1,-1))*4096)
    data[8:12] = data[0x8008:0x800c] = b'KNLT'
    ieee = bytes(range(1, 9))
    data[lab.MAC:lab.MAC+8] = ieee[2:] + ieee[:2]
    data[lab.IEEE_POS:lab.IEEE_POS+8] = ieee
    data[0xec615:0xec615+len(lab.MODEL)] = lab.MODEL
    return bytes(data)


def synthetic_image(size=185908):
    # Sparse candidate, full-length erase/readback path with a handful of non-FF blocks per sector.
    b = bytearray(b'\xff'*size)
    b[2:6] = w.VERSION.to_bytes(4, 'little')
    b[6:12] = b'\x5d\x02KNLT'
    b[18:20] = w.VENDOR.to_bytes(2, 'little')
    b[20:22] = w.PRODUCT.to_bytes(2, 'little')
    b[24:28] = size.to_bytes(4, 'little')
    b[32:42] = b'PS-HPS-ZRD'
    b[48:55] = b'v1.0.08'
    for pos in range(0, size-128, S):
        b[pos+64:pos+96] = bytes([0xA5])*32
    b[-4:] = (binascii.crc32(b[:-4])^0xffffffff).to_bytes(4,'little')
    return bytes(b)


STOCK = synthetic_stock()
BACKUP_SHA = w.sha(STOCK)
IMAGE = synthetic_image()
SHA = w.sha(IMAGE)
TARGET = w.prepare_image(IMAGE, SHA)
LIMIT = len(TARGET)
STAGED = BLANK[:32]+TARGET[32:]


@contextmanager
def virtual_session(data, *, link_type=w.WriteLink):
    driver = lab.get_flasher()
    driver.time = SimpleNamespace(time=count(0,10).__next__, sleep=lambda _:None)
    serial_mock = SimpleNamespace(Serial=lambda **kw:data if kw['baudrate']==460800 else ReadOnlyUART(**kw))
    with ExitStack() as stack:
        stack.enter_context(patch.object(serial, 'Serial', side_effect=AssertionError('hardware forbidden')))
        stack.enter_context(patch.object(lab, 'get_flasher', return_value=driver))
        stack.enter_context(patch.object(lab.probe.time, 'sleep', lambda _:None))
        stack.enter_context(redirect_stdout(io.StringIO()))
        with lab.connect(serial_mock,'DATA','RESET',STOCK, lambda _:None,baud=460800,link_type=link_type) as link:
            yield link


class Emulated:
    """A sector model for fault injection tests."""
    def __init__(self):
        self.mem=bytearray(STOCK)
        self.sr=28
        self.limit=0
        self.commit_enabled=False
        self.chunk=256
        self.f=SimpleNamespace(FlashReady=None)
        self.events=[]
        self.after_program=lambda pos:None
        self.after_erase=lambda pos:None

    def read_page(self,pos):
        return self.block(pos,P)

    def block(self,pos,n):
        return bytes(self.mem[pos:pos+n])

    def erase_sector(self,pos):
        assert self.sr==0 and 0<=pos<=self.limit-S and pos%S==0
        self.events.append(('erase',pos))
        self.mem[pos:pos+S]=BLANK
        self.after_erase(pos)

    def program(self,pos,data):
        assert self.sr==0 and 0<=pos<=self.limit-32 and (pos or self.commit_enabled)
        assert len(data)==32 and not pos%32 and self.block(pos,32)==BLANK[:32]
        self.events.append(('write',pos))
        self.mem[pos:pos+32]=data
        self.after_program(pos)


def go(link,mode='install',**kw):
    return w.run(link,mode,STOCK,IMAGE,SHA,lambda _:None,
                 backup_sha256=BACKUP_SHA, allow_bp=mode!='inspect',confirmed=mode!='inspect',
                 before_first_boot=mode in ('resume','restore'),**kw)


class TestWriter(unittest.TestCase):
    def setUp(self):
        self.link=Emulated()
        self.enterContext(patch.object(w,'chip_status',side_effect=lambda l,b,log:l.sr))
        self.enterContext(patch.object(w,'prepare_status',side_effect=lambda l,initial,target,log:setattr(l,'sr',target)))
        self.enterContext(patch.object(w,'expect',side_effect=lambda l,sr,log:self.assertEqual(l.sr,sr)))

    def test_roundtrip(self):
        go(self.link)
        self.assertEqual(self.link.mem,TARGET+STOCK[LIMIT:])
        self.assertEqual(self.link.events[-1],('write',0))
        self.assertEqual(self.link.sr,0)
        go(self.link,'inspect')
        go(self.link,'restore')
        self.assertEqual(self.link.mem,STOCK)
        self.assertEqual(self.link.sr,28)
        self.assertEqual(self.link.events[-1],('write',0))

    def test_bad_image(self):
        with self.assertRaises(ValueError):w.prepare_image(IMAGE,'0'*64)
        for offset in (3,6,8,18,20,24,32,49,-1):
            b=bytearray(IMAGE)
            b[offset]^=1
            with self.assertRaises(ValueError):w.prepare_image(bytes(b),w.sha(b))

    def test_reject_unknown_backup(self):
        with self.assertRaises(ValueError):lab.validate_backup(STOCK[:-1],BACKUP_SHA)
        with self.assertRaises(ValueError):lab.validate_backup(STOCK[1:]+b'0',BACKUP_SHA)

    def test_backup_identity_and_layout(self):
        lab.validate_backup(STOCK, BACKUP_SHA.upper())
        for pos in (8, 0x8008, lab.IEEE_POS, lab.MAC, 0xec615):
            data = bytearray(STOCK)
            data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                lab.validate_backup(data, w.sha(data))
        for empty in (bytes(8), b'\xff'*8):
            data = bytearray(STOCK)
            data[lab.IEEE_POS:lab.IEEE_POS+8] = data[lab.MAC:lab.MAC+8] = empty
            with self.assertRaisesRegex(ValueError, 'Blank backup IEEE'):
                lab.validate_backup(data, w.sha(data))

    def test_other_sensor_same_model(self):
        other = bytes(range(2, 10))
        self.link.mem[lab.IEEE_POS:lab.IEEE_POS+8] = other
        self.link.mem[lab.MAC:lab.MAC+8] = other[2:] + other[:2]
        with self.assertRaises(w.BadLink):
            go(self.link)
        self.assertEqual(self.link.events, [])
        self.assertEqual(self.link.sr, 28)

    def test_cli_guards_before_port_access(self):
        with TemporaryDirectory() as folder, patch.object(serial, 'Serial') as uart:
            src = Path(folder) / 'stock.bin'
            dst = Path(folder) / 'app.bin'
            src.write_bytes(STOCK)
            dst.write_bytes(IMAGE)
            ports = ['--data', 'COM11', '--reset', 'COM12']
            stock = ['--backup', str(src), '--backup-sha256', BACKUP_SHA]
            binary = ['--image', str(dst), '--image-sha256', SHA]
            with redirect_stdout(io.StringIO()) as log:
                w.main(['plan', *stock, *binary])
            self.assertIn('PLAN OK', log.getvalue())
            with self.assertRaisesRegex(ValueError, '--stock-bp'):
                w.main(['install', *stock, *binary, *ports, '--yes', '--allow-bp-change'])
            stock[-1] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'Backup SHA-256'):
                w.main(['inspect', *stock, *binary, *ports])
            with self.assertRaisesRegex(ValueError, 'Backup SHA-256'):
                lab.main([*stock, *ports])
            uart.assert_not_called()

    def test_silent_if_no_confirmation(self):
        with self.assertRaises(ValueError):w.run(self.link,'install',STOCK,IMAGE,SHA,print,backup_sha256=BACKUP_SHA)
        self.assertEqual(self.link.events,[])

    def test_wrong_board(self):
        for pos in (0x1234,0x405e0,lab.MAC+1,lab.CAL+S-1,0xd8214,0xec615):
            link=Emulated()
            link.mem[pos]^=1
            if pos==0x405e0:
                # only guard pages are compared outside the range
                link.mem[0x40080]^=1
            with self.assertRaises((ValueError,w.BadLink)):go(link)
            self.assertEqual(link.sr,28)
            self.assertEqual(link.events,[])

    def test_retry_erase_once(self):
        already=set()
        def damage(addr):
            if addr in (64, 0x2000+64) and addr not in already:
                already.add(addr)
                self.link.mem[addr]^=1
        self.link.after_program=damage
        go(self.link)
        self.assertEqual(len(already),2)
        self.assertEqual(self.link.mem,TARGET+STOCK[LIMIT:])
        for off in (0,0x2000):
            self.assertEqual(self.link.events.count(('erase',off)),2)
        self.assertEqual(self.link.events.count(('write',0)),1)

    def test_repeat_address_stops(self):
        def damage(addr):
            if addr==64:self.link.mem[64]^=1
        self.link.after_program=damage
        with self.assertRaises(w.BadLink):go(self.link,retries=2)
        self.assertEqual(self.link.events.count(('erase',0)),2)
        self.assertNotIn(('write',0),self.link.events)

    def test_erase_failed(self):
        self.link.after_erase=lambda pos:self.link.mem.__setitem__(pos+50,0)
        with self.assertRaises(w.BadLink):go(self.link)
        self.assertEqual(self.link.events,[('erase',0)])

    def test_unstable_read(self):
        original=self.link.block
        def block(pos,n):
            data=original(pos,n)
            if pos==0 and n==P and ('write',64) in self.link.events:
                data=bytes([data[0]^1])+data[1:]
            return data
        self.link.block=block
        with self.assertRaisesRegex(w.BadLink,'UNSTABLE'):go(self.link)
        self.assertEqual(self.link.events.count(('erase',0)),1)
        self.assertNotIn(('write',0),self.link.events)

    def test_outside_corruption_stops(self):
        def damage(addr):
            if addr==0x3000+64:self.link.mem[lab.CAL+20]^=1
        self.link.after_program=damage
        with self.assertRaisesRegex(w.BadLink,'MAC/CAL'):go(self.link)
        self.assertNotIn(('write',0),self.link.events)

    def test_earlier_sector_corruption_stops(self):
        def damage(addr):
            if addr==0x3000+64:self.link.mem[0x1000+64]^=1
        self.link.after_program=damage
        with self.assertRaisesRegex(w.BadLink,'full-area'):go(self.link)
        self.assertNotIn(('write',0),self.link.events)

    def test_interrupted_restore(self):
        self.link.mem[:3*S]=STAGED[:3*S]
        self.link.mem[3*S:4*S]=BLANK
        self.link.mem[3*S+2]=0
        self.link.sr=0
        go(self.link,'restore')
        self.assertEqual(self.link.mem,STOCK)
        self.assertEqual(self.link.sr,28)

    def test_resume(self):
        self.link.mem[:2*S]=STAGED[:2*S]
        self.link.mem[2*S:3*S]=BLANK
        self.link.sr=0
        go(self.link,'resume')
        self.assertEqual(self.link.mem[:LIMIT],TARGET)
        self.assertNotIn(('erase',0),self.link.events)
        self.assertNotIn(('erase',S),self.link.events)

    def test_refuse_new_firmware_on_restore(self):
        self.link.mem[:S]=b'x'*S
        with self.assertRaises(ValueError):go(self.link,'restore')
        self.assertEqual(self.link.events,[])


class TestDriver(unittest.TestCase):
    def test_read_only_probe(self):
        data=ReadOnlyUART(baudrate=460800,source=STOCK)
        data.replies={0x9f:lab.GD,5:bytes([28]),0x5a:bytes(4)}
        with virtual_session(data,link_type=lab.probe.Link) as link:
            lab.probe_stock(link,STOCK,lambda _:None,backup_sha256=BACKUP_SHA)
        self.assertEqual(set(data.operations),{3,5,0x9f,0x5a})
        self.assertEqual(data.dividers,[104])

    def test_gd80_uart(self):
        data=GD80UART(baudrate=460800,source=STOCK)
        with virtual_session(data) as link:
            go(link)
        self.assertEqual(data.memory,TARGET+STOCK[LIMIT:])
        self.assertEqual(data.sr1,0)
        programs=[c for c in data.commands if c[0]==2]
        self.assertEqual(programs[-1],b'\x02\x00\x00\x00'+TARGET[:32])
        self.assertTrue(all(c[1:4]!=bytes(3) for c in programs[:-1]))
        self.assertTrue(all(len(c)==36 for c in programs))
        self.assertTrue(all(c[0] in (3,5,0x9f,0x5a,4,6,1,0x20,2) for c in data.commands))

    def test_wrong_flash(self):
        for op,value in ((0x9f,b'\x5e\x32\x14'), (5,b'\x01'), (5,b'\x80'), (0x5a,b'SFDP')):
            data=ReadOnlyUART(baudrate=460800,source=STOCK)
            data.replies={0x9f:lab.GD,5:bytes([28]),0x5a:bytes(4),0x35:bytes(1)}
            data.replies[op]=value
            with virtual_session(data) as link, self.assertRaises(ValueError):
                go(link)
            self.assertTrue(set(data.operations).issubset({3,5,0x9f,0x5a,0x35}))

    def test_refuse_out_of_range(self):
        data=GD80UART(baudrate=460800,source=STOCK)
        with virtual_session(data) as link:
            link.limit=LIMIT
            for addr in (-1, 0, LIMIT, 0x40000, 0xfe000):
                with self.assertRaises(ValueError):link.program(addr,bytes(32))
            with self.assertRaises(ValueError):link.erase_sector(LIMIT)
            with self.assertRaises(ValueError):w.tx(link,b'\x60')
            self.assertTrue(all(c[0]==3 for c in data.commands))


class BadFirstDivider(GD80UART):
    """Truncate the first divider read to model the short 8/9 response at div=104."""
    def write(self,data):
        n = super().write(data)
        if bytes(data)==b'\xfe' and self.register==0xb2 and self.dividers[-1]==104:
            self.pending.pop()
        return n


class TestReconnect(unittest.TestCase):
    def test_reconnect_after_short_B2(self):
        expected_fallback = [104,106]
        # Run the probe and installation as separate sessions. The second session
        # must tune from scratch even if the first one ended with div=106.
        for mode,expected in [('probe',28),('install',0),('restore',28)]:
            if mode=='probe':
                memory=STOCK
                sr=28
            data=BadFirstDivider(source=memory, baudrate=460800, sr1=sr)
            history=[]
            with virtual_session(data) as link:
                if mode=='probe':
                    lab.probe_stock(link,STOCK,history.append,backup_sha256=BACKUP_SHA)
                else:
                    go(link,mode,retries=2)
            self.assertEqual(data.dividers,expected_fallback)
            self.assertEqual(data.sr1,expected)
            changed=[c for c in data.commands if c[0]==1]
            self.assertEqual(changed, [] if mode=='probe' else [bytes([1,expected])])
            self.assertEqual(data.memory, TARGET+STOCK[LIMIT:] if mode=='install' else STOCK)
            memory,sr=data.memory,data.sr1
        self.assertEqual(memory,STOCK)

    def test_no_retry_during_write(self):
        class BrokenEcho(BadFirstDivider):
            def read(self,n):
                first=len(self.commands)
                result=super().read(n)
                if len(self.commands)>first and self.commands[-1][0]==2:
                    return result[:-1]
                return result
        data=BrokenEcho(source=STOCK,baudrate=460800,sr1=28)
        with virtual_session(data) as link,self.assertRaises(w.BadLink):
            go(link,retries=2)
        self.assertEqual(data.dividers,[104,106])
        self.assertEqual(sum(c[0]==0x20 for c in data.commands),1)
        self.assertEqual(sum(c[0]==2 for c in data.commands),1)
        self.assertEqual(data.memory[:32],b'\xff'*32)


if __name__=='__main__':
    unittest.main()
