#!/usr/bin/env python3
"""Local integration test: 3 clients, 1 DNS server, 24 independent routes each.

Run under an isolated Linux network namespace (see docs/usage.md). No public
resolvers, external interfaces, Android SDK or third-party Python packages.
"""
import argparse
import asyncio
import re
import tempfile
import subprocess
from pathlib import Path

SERVER = ('127.0.0.80', 18553)
DOMAIN = 'a.example.net'
COUNT = 24
ECHOES = 140


class Route(asyncio.DatagramProtocol):
    def __init__(self, up):
        self.up = up
        self.responses = 0
        self.peer = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        if not self.up:
            return
        if peer == SERVER:
            self.responses += 1
            self.transport.sendto(packet, self.peer)
        else:
            self.peer = peer
            asyncio.get_running_loop().call_later(.035, self.forward, packet)

    def forward(self, packet):
        if self.up and not self.transport.is_closing():
            self.transport.sendto(packet, SERVER)


async def echo(reader, writer):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def check_client(binary, work, case, available):
    loop = asyncio.get_running_loop()
    routes = []
    args = []
    port = 17000 + case
    log = work / f'client-{case}.log'
    for number in range(1, COUNT + 1):
        addr = f'127.1.{case}.{number}'
        route = Route(number in available)
        await loop.create_datagram_endpoint(lambda: route, local_addr=(addr, 18553))
        routes.append(route)
        args.extend(['--resolver', f'{addr}:18553'])
    with log.open('wb') as output:
        process = await asyncio.create_subprocess_exec(
            binary, '--power-profile', 'balanced', '--domain', DOMAIN, '--tcp-listen-port', str(port), *args,
            stdout=output, stderr=subprocess.STDOUT)
    try:
        started = loop.time()
        while True:
            lines = log.read_text()
            ready = re.search(r'SSTREAM ready index=(\d+) .*verified=(\d+) ', lines)
            if ready:
                assert int(ready[1]) in available, lines[-1000:]
                break
            assert process.returncode is None and loop.time() - started < 20, lines[-1000:]
            await asyncio.sleep(.1)
        connected = loop.time() - started
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        # A long-lived stream must not be replayed or replaced on promotion.
        for seq in range(ECHOES):
            if case == 3 and seq == 55:
                assert 'verified=6 ' in log.read_text()
                assert all(route.responses > 0 for route in routes[:6])
                assert not any(route.responses for route in routes[6:])
                before_cut = len(log.read_text())
                for route in routes[:3]:
                    route.up = False
            data = f'echo:{case}:{seq}:'.encode() + b'x' * 180
            writer.write(data)
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(len(data)), 4) == data
            await asyncio.sleep(.2)
        writer.close()
        await writer.wait_closed()
        lines = log.read_text()
        assert lines.count('SSTREAM searching') == 1, lines[-1000:]
        assert max(map(int, re.findall(r'verified=(\d+)', lines))) <= 6
        if case == 3:
            # Native PTO recovery alone can occasionally finish this test.
            # Require the in-session recheck to cover a route we actually cut.
            checked = set(map(int, re.findall(r'SSTREAM recheck index=(\d+) ', lines[before_cut:])))
            assert checked & {1, 2, 3}, lines[-1000:]
            assert any(r.responses for r in routes[6:]), 'pool did not refill'
        else:
            assert all(int(i) in available for i in re.findall(r'SSTREAM ready index=(\d+)', lines))
        print(f'PASS case={case}: connected in {connected:.2f}s; {ECHOES} echoes on one TCP stream', flush=True)
    finally:
        if process.returncode is None:
            process.terminate()
        await asyncio.wait_for(process.wait(), 4)
        for route in routes:
            route.transport.close()
    assert process.returncode == 0


async def main(args, work):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', 'key', '-out', 'cert', '-subj', f'/CN={DOMAIN}'], cwd=work,
                   check=True, stderr=subprocess.DEVNULL)
    target = await asyncio.start_server(echo, '127.0.0.1', 18888)
    with (work / 'server.log').open('wb') as output:
        server = await asyncio.create_subprocess_exec(
            args.server, '--dns-listen-ipv4', SERVER[0], '--dns-listen-port', str(SERVER[1]),
            '--domain', DOMAIN, '--target-address', '127.0.0.1:18888', '--cert', 'cert',
            '--key', 'key', '--mtu', '850', cwd=work, stdout=output, stderr=subprocess.STDOUT)
    try:
        await asyncio.sleep(.2)
        assert server.returncode is None
        results = await asyncio.gather(*(
            check_client(args.client, work, i, up) for i, up in
            enumerate(({1}, {COUNT}, set(range(1, COUNT + 1))), 1)), return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
    finally:
        # asyncio.Server.wait_closed waits for existing upstream sockets too.
        # Stop the QUIC side first so it can release those sockets.
        target.close()
        if server.returncode is None:
            server.terminate()
        try:
            await asyncio.wait_for(server.wait(), 4)
        except asyncio.TimeoutError:
            server.kill()
            await server.wait()
            raise
        await asyncio.wait_for(target.wait_closed(), 4)
    assert server.returncode == 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('server', type=lambda p: Path(p).resolve())
    parser.add_argument('client', type=lambda p: Path(p).resolve())
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(main(parser.parse_args(), Path(temp)))
