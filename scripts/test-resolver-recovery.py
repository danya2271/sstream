#!/usr/bin/env python3
"""Exercise early QUIC rejection and a changing DNS request limit on loopback."""
import asyncio
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


class Route(asyncio.DatagramProtocol):
    server = ('127.0.0.80', 18553)
    limit = None
    drop_short = False
    dropped = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if peer == self.server:
            dest = self.client
        else:
            self.client = peer
            dest = self.server
            if (self.limit and len(data) > self.limit) or (self.drop_short and len(data) < 180):
                self.dropped += 1
                return
        asyncio.get_running_loop().call_later(.018, self.forward, data, dest)

    def forward(self, data, dest):
        if not self.transport.is_closing():
            self.transport.sendto(data, dest)


async def echo(reader, writer):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def stop(process):
    if process.returncode is None:
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), 4)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise
    assert process.returncode == 0


async def test(server, client, work):
    domain = 'a.example.net'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', 'key', '-out', 'cert', '-subj', f'/CN={domain}'], cwd=work,
                   check=True, stderr=subprocess.DEVNULL)
    processes = []
    log = work / 'client'

    async def launch(name, binary, *options):
        with (work / name).open('wb') as output:
            proc = await asyncio.create_subprocess_exec(
                binary, '--domain', domain, *options, cwd=work, stdin=asyncio.subprocess.PIPE,
                env=dict(os.environ, SLIPSTREAM_MAX_CONNECTIONS='1', SSTREAM_CONTROL_STDIN='1'),
                stdout=output, stderr=subprocess.STDOUT)
        processes.append(proc)
        return proc

    async def start_server(name):
        proc = await launch(name, server, '--dns-listen-ipv4', Route.server[0], '--dns-listen-port',
                            str(Route.server[1]), '--target-address', '127.0.0.1:18888',
                            '--cert', 'cert', '--key', 'key', '--mtu', '850')
        await asyncio.sleep(.2)
        assert proc.returncode is None
        return proc

    async def wait_for(path, pattern):
        async def poll():
            while not re.search(pattern, path.read_text()):
                await asyncio.sleep(.025)
        await asyncio.wait_for(poll(), 5)

    target = await asyncio.start_server(echo, '127.0.0.1', 18888)
    transport, route = await asyncio.get_running_loop().create_datagram_endpoint(
        Route, local_addr=('127.1.0.1', 18553))
    try:
        # Fill the only slot so the next client sees a close before 1-RTT.
        full = await start_server('full')
        holder = await launch('holder', client, '--resolver', '127.0.0.80:18553',
                              '--tcp-listen-port', '17001')
        await wait_for(work / 'holder', 'SSTREAM ready')
        proc = await launch('client', client, '--power-profile', 'adaptive',
                            '--resolver', '127.1.0.1:18553', '--tcp-listen-port', '17000')
        await wait_for(log, r'SSTREAM handshake index=1 event=closed .*remote=2 .*retry_ms=2000')
        text = log.read_text()
        assert 'SSTREAM failed' not in text and 'MTU reduced' not in text
        await stop(holder)
        await stop(full)
        await start_server('available')
        proc.stdin.write(b'N')
        await proc.stdin.drain()
        await wait_for(log, 'SSTREAM network recheck searching')
        await wait_for(log, 'SSTREAM ready')
        reader, writer = await asyncio.open_connection('127.0.0.1', 17000)
        try:
            async def check(size):
                payload = os.urandom(size)
                writer.write(payload)
                await writer.drain()
                assert await asyncio.wait_for(reader.readexactly(size), 12) == payload
            await check(128)
            await asyncio.sleep(1.05)
            # A few lost small requests/PTOs should not reduce the size of
            # later uploads. Hold the same socket, then let retries through.
            route.drop_short = True
            asyncio.get_running_loop().call_later(4.4, setattr, route, 'drop_short', False)
            await check(1)
            assert route.dropped > 0 and 'Client resolver MTU reduced:' not in log.read_text()
            route.drop_short = False
            route.dropped = 0
            await check(1200)
            await asyncio.sleep(1.05)
            # Apply the limit only to requests, never to the handshake or replies.
            route.limit = 245
            await check(32768)
            assert route.dropped > 0 and 'Client resolver MTU reduced:' in log.read_text()
            assert log.read_text().count('SSTREAM searching') == 1
        finally:
            writer.close()
    except BaseException:
        if log.exists():
            print(log.read_text()[-2400:], file=sys.stderr)
        raise
    finally:
        transport.close()
        target.close()
        for process in reversed(processes):
            if process.returncode is None:
                await stop(process)
        await asyncio.wait_for(target.wait_closed(), 4)
    assert all(p.returncode == 0 for p in processes)
    print('PASS: early busy, network change, short query loss, 32 KiB echo on the same stream after MTU reduction')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp)))
