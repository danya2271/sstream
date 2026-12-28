#!/usr/bin/env python3
"""Loopback-only Adaptive test. Run in an isolated Linux network namespace."""
import asyncio
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SERVER = ('127.0.0.80', 18553)
DOMAIN = 'a.example.net'


class Route(asyncio.DatagramProtocol):
    def __init__(self, number):
        self.delay = (10 + number % 4 * 3) / 1000
        self.up = True
        self.requests = self.answers = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        if not self.up:
            return
        if peer == SERVER:
            self.answers += 1
            dest = self.client
        else:
            self.client = peer
            self.requests += 1
            dest = SERVER
        asyncio.get_running_loop().call_later(self.delay, self.forward, packet, dest)

    def forward(self, packet, dest):
        if self.up and not self.transport.is_closing():
            self.transport.sendto(packet, dest)


async def test(server, client, work, limit):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', 'key', '-out', 'cert', '-subj', f'/CN={DOMAIN}'], cwd=work,
                   check=True, stderr=subprocess.DEVNULL)
    loop = asyncio.get_running_loop()
    log = work / 'client'
    processes, routes, args = [], [], []

    async def launch(name, binary, options):
        with (work / name).open('wb') as output:
            proc = await asyncio.create_subprocess_exec(binary, '--domain', DOMAIN, *options, cwd=work,
                env=dict(os.environ, SSTREAM_CONTROL_STDIN='1'), stdin=asyncio.subprocess.PIPE,
                stdout=output, stderr=subprocess.STDOUT)
        processes.append(proc)
        return proc

    async def echo(reader, writer):
        try:
            while data := await reader.read(8192):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def ping(i):
        r, w = await asyncio.open_connection('127.0.0.1', 17000)
        try:
            data = i.to_bytes(4, 'big')
            w.write(data)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(4), 4) == data
        finally:
            w.close()

    target = await asyncio.start_server(echo, '127.0.0.1', 18888)
    try:
        for n in range(18):
            addr = f'127.1.0.{n+1}'
            route = Route(n)
            if limit == 3:
                route.up = n < 2
            await loop.create_datagram_endpoint(lambda: route, local_addr=(addr, 18553))
            routes.append(route)
            args += ['--resolver', f'{addr}:18553']
        await launch('server', server, ['--dns-listen-ipv4', SERVER[0], '--dns-listen-port', str(SERVER[1]),
            '--target-address', '127.0.0.1:18888', '--cert', 'cert', '--key', 'key', '--mtu', '850'])
        await asyncio.sleep(.2)
        cl = await launch('client', client, ['--tcp-listen-port', '17000', '--power-profile', 'adaptive', *args])
        started = loop.time()
        while 'SSTREAM ready' not in log.read_text():
            assert loop.time() - started < 8 and cl.returncode is None
            await asyncio.sleep(.05)
        reader, writer = await asyncio.open_connection('127.0.0.1', 17000)
        payload = os.urandom(320 * 2048)

        async def send():
            for i in range(0, len(payload), 2048):
                writer.write(payload[i:i+2048])
                await writer.drain()
                await asyncio.sleep(.025)

        async def exercise(cut):
            await asyncio.sleep(2.5)
            counters = [r.answers for r in routes]
            await asyncio.gather(*(ping(i) for i in range(8)))
            await asyncio.sleep(1.7)
            used = sum(r.answers - old > 3 for r, old in zip(routes, counters))
            print('active routes carrying replies:', used, flush=True)
            assert used == limit
            if cut:
                for r in routes[:3]:
                    r.up = False
                await asyncio.gather(*(ping(i) for i in range(8, 16)))

        async def transfer(cut):
            received, _, _ = await asyncio.wait_for(asyncio.gather(
                reader.readexactly(len(payload)), send(), exercise(cut)), 40)
            assert received == payload

        if limit == 3:
            # Keep two paths carrying data while the other sixteen ignore
            # handshakes. Restore a third after its failed trial, then signal
            # a handoff while more independent probes are in flight.
            async def recover():
                while 'SSTREAM failed index=3\n' not in log.read_text():
                    await asyncio.sleep(.05)
                assert 'verified=2 ' in log.read_text()
                routes[2].up = True
                cl.stdin.write(b'N')
                await cl.stdin.drain()
                while 'verified=3 ' not in log.read_text():
                    await asyncio.sleep(.05)
                count = routes[2].answers
                await asyncio.gather(*(ping(i) for i in range(8)))
                await asyncio.sleep(.6)
                assert routes[2].answers > count + 3

            received, _, _ = await asyncio.wait_for(asyncio.gather(
                reader.readexactly(len(payload)), send(), recover()), 14)
            assert received == payload
            writer.close()
            text = log.read_text()
            assert text.count('SSTREAM searching') == 1 and 'SSTREAM network recheck' in text
            assert 'SSTREAM restart' not in text
            # Silent resolvers cannot launch twice before the previous
            # handshake has timed out, even across a network handoff.
            busy = set()
            for event, idx in re.findall(r'(connect attempt:|failed) index=(\d+)', text):
                if int(idx) > 3:
                    if event == 'failed':
                        busy.discard(idx)
                    else:
                        assert idx not in busy, f'duplicate probe for {idx}'
                        busy.add(idx)
            assert all(p.returncode is None for p in processes)
            print('PASS: two paths, a returning third, network handoff and unchanged TCP stream')
        else:
            # Legacy clients can only exercise the original six-path scenario.
            await transfer(cut=limit < 12)
            cl.stdin.write(b'L')
            await cl.stdin.drain()
            await asyncio.sleep(17 if limit == 12 else 12)
            cl.stdin.write(b'A')
            await cl.stdin.drain()
            writer.write(b'resume')
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(6), 4) == b'resume'
            if limit == 12:
                # Stale standby paths must carry traffic again before we cut three.
                await transfer(cut=True)
            writer.close()
            text = log.read_text()
            assert text.count('SSTREAM searching') == 1
            assert max(map(int, re.findall(r'SSTREAM stats active=(\d+)', text))) == limit
            if limit == 12:
                assert 'direction=3 ' in text and ' rates=' in text
                assert ':I:' in text and ':B:' in text
            print('PASS: duplex, parallel pings, three routes down, idle and resume, limit', limit)
    except BaseException:
        if log.exists():
            print(log.read_text()[-3200:], file=sys.stderr)
        raise
    finally:
        target.close()
        for proc in reversed(processes):
            if proc.returncode is None:
                proc.terminate()
            await asyncio.wait_for(proc.wait(), 5)
        for r in routes:
            r.transport.close()
        await asyncio.wait_for(target.wait_closed(), 4)
    assert all(p.returncode == 0 for p in processes)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp),
                         int(sys.argv[3]) if len(sys.argv) > 3 else 12))
