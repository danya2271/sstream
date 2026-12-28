#!/usr/bin/env python3
"""Loopback regression: abandoned sessions expire without evicting a live stream."""
import asyncio
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


async def test(server, client, work):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', 'key', '-out', 'cert', '-subj', '/CN=slipstream'], cwd=work,
                   check=True, stderr=subprocess.DEVNULL)
    processes = []
    writers = []
    log = work / 'server'

    async def launch(name, binary, *args):
        with (work / name).open('wb') as output:
            proc = await asyncio.create_subprocess_exec(binary, *args, cwd=work, stdout=output,
                stderr=subprocess.STDOUT, env=dict(os.environ, SLIPSTREAM_MAX_CONNECTIONS='4',
                                                   SSTREAM_LOOPBACK_ONLY='1'))
        processes.append(proc)
        return proc

    async def echo(reader, writer):
        try:
            while data := await reader.read(1024):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def connect(index, address='127.0.0.80'):
        name = f'client-{index}'
        return await launch(name, client, '--domain', 'a.example.net', '--resolver', address + ':18553',
                            '--tcp-listen-port', str(17100 + index), '--power-profile', 'adaptive')

    async def open_stream(index):
        proc = await connect(index)
        for _ in range(150):
            if 'SSTREAM ready ' in (work / f'client-{index}').read_text():
                break
            assert proc.returncode is None
            await asyncio.sleep(.02)
        else:
            raise AssertionError('no handshake: ' + (work / f'client-{index}').read_text()[-500:])
        reader, writer = await asyncio.open_connection('127.0.0.1', 17100 + index)
        writers.append(writer)

        async def verify():
            writer.write(b'echo')
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), 3) == b'echo'

        await verify()
        return proc, verify

    class LostReplies(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport
            self.received = asyncio.Event()

        def datagram_received(self, packet, peer):
            if peer[0] == '127.0.0.80':
                self.received.set()
            else:
                self.transport.sendto(packet, ('127.0.0.80', 18553))

    target = await asyncio.start_server(echo, '127.0.0.1', 18888)
    udp, route = await asyncio.get_running_loop().create_datagram_endpoint(
        LostReplies, local_addr=('127.0.0.81', 18553))
    try:
        sv = await launch('server', server, '--domain', '*.example.net', '--dns-listen-ipv4',
                          '127.0.0.80', '--dns-listen-port', '18553', '--target-address',
                          '127.0.0.1:18888', '--cert', 'cert', '--key', 'key', '--mtu', '850')
        await asyncio.sleep(.25)
        assert sv.returncode is None
        live, verify = await open_stream(1)
        # Lose a completed connection and its open TCP socket without a QUIC close.
        for i in (2, 3):
            lost, _ = await open_stream(i)
            lost.kill()
            await lost.wait()
        pending = await connect(4, '127.0.0.81')
        await asyncio.wait_for(route.received.wait(), 2)
        await asyncio.sleep(.25)
        pending.kill()
        await pending.wait()
        # A new client must fit when the half-open slot expires, then the two
        # old sockets must be released. Keep using the exact same live stream.
        for n in range(1, 15):
            await asyncio.sleep(5)
            assert sv.returncode is None and live.returncode is None
            await verify()
            if n == 7:
                assert re.search(r'cleanup .*unfinished=[1-9]', log.read_text()), log.read_text()[-500:]
                _, verify_second = await open_stream(5)
            if n > 7:
                await verify_second()
        assert sum(map(int, re.findall(r'cleanup idle=(\d+)', log.read_text()))) >= 2
        await open_stream(6)
        assert 'SSTREAM restart' not in (work / 'client-1').read_text()
        print('PASS: dropped handshake and abandoned streams expired; live TCP continued, new clients admitted')
    finally:
        for writer in writers:
            writer.close()
        udp.close()
        target.close()
        for proc in reversed(processes):
            if proc.returncode is None:
                proc.terminate()
            await asyncio.wait_for(proc.wait(), 5)
        await asyncio.wait_for(target.wait_closed(), 4)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp)))
