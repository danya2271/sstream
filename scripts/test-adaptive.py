#!/usr/bin/env python3
"""Exercise the adaptive pool and a slow receiver in a private network namespace."""
import asyncio
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


async def test(server, client, work):
    domain = 'a.example.net'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', 'key', '-out', 'cert', '-subj', f'/CN={domain}'], cwd=work,
                   check=True, stderr=subprocess.DEVNULL)
    payload = os.urandom(2 * 1024 * 1024)
    blocked, resume = asyncio.Event(), asyncio.Event()
    delivered = asyncio.get_running_loop().create_future()

    async def upstream(reader, writer):
        try:
            request = await reader.readexactly(1)
            if request == b'U':
                blocked.set()
                await resume.wait()
                actual = await reader.readexactly(len(payload))
                delivered.set_result(actual == payload)
                writer.write(b'done')
            elif request == b'D':
                assert await reader.read(1) == b''  # request was half-closed
                writer.write(payload * 2)
            else:
                writer.write(await reader.readexactly(4))
            await writer.drain()
        finally:
            writer.close()

    target = await asyncio.start_server(upstream, '127.0.0.1', 18888, limit=8192)
    # Limit kernel read-ahead too, so pausing the receiver applies real TCP backpressure.
    target.sockets[0].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    endpoints = [f'127.2.0.{i}' for i in range(1, 7)]
    args = [arg for ip in endpoints for arg in ('--resolver', ip + ':18553')]
    processes = []
    async def launch(name, binary, options, pipe=False):
        with (work / name).open('wb') as log:
            env = dict(os.environ)
            if pipe:
                env['SSTREAM_CONTROL_STDIN'] = '1'
            process = await asyncio.create_subprocess_exec(binary, '--domain', domain, *options,
                cwd=work, stdout=log, stderr=subprocess.STDOUT,
                env=env, stdin=asyncio.subprocess.PIPE if pipe else None)
            processes.append(process)
            return process

    async def ping(i):
        r, w = await asyncio.open_connection('127.0.0.1', 17000)
        try:
            data = i.to_bytes(4, 'big')
            w.write(b'P' + data)
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(4), 4) == data
        finally:
            w.close()

    async def wait_status(pattern, seconds=10):
        async def check():
            while True:
                statuses = re.findall(r'SSTREAM stats active=(\d+)', (work/'client').read_text())
                if statuses and re.fullmatch(pattern, statuses[-1]):
                    return
                await asyncio.sleep(.1)
        await asyncio.wait_for(check(), seconds)

    try:
        await launch('server', server, ['--dns-listen-port', '18553', '--target-address', '127.0.0.1:18888',
                                       '--cert', 'cert', '--key', 'key', '--mtu', '850'])
        await asyncio.sleep(.2)
        client_process = await launch('client', client, [*args, '--tcp-listen-port', '17000', '--power-profile', 'adaptive'], pipe=True)
        await wait_status('1')
        await ping(1)
        # Local Android power and physical-network hints use this pipe.
        # They must not drop the QUIC session or leave the tunnel unusable.
        client_process.stdin.write(b'LN')
        await client_process.stdin.drain()
        async def hint_seen():
            while True:
                text = (work / 'client').read_text()
                if 'SSTREAM power mode=L' in text and 'SSTREAM network recheck' in text:
                    return
                await asyncio.sleep(.05)
        await asyncio.wait_for(hint_seen(), 6)
        await ping(2)
        await wait_status('[23]')
        r, w = await asyncio.open_connection('127.0.0.1', 17000)
        w.write(b'U' + payload)
        await asyncio.wait_for(blocked.wait(), 4)
        # Require six simultaneous paths, not just six completed handshakes.
        # A validated resolver can also be held on standby when RTTs diverge.
        await wait_status('6')
        await asyncio.gather(*(ping(i) for i in range(2, 10)))
        resume.set()
        assert await asyncio.wait_for(delivered, 45)
        assert await asyncio.wait_for(r.readexactly(4), 4) == b'done'
        w.close()
        # Backpressure in the other direction must not block other streams.
        r, w = await asyncio.open_connection('127.0.0.1', 17000, limit=8192)
        w.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        w.write(b'D')
        w.write_eof()
        assert await asyncio.wait_for(r.readexactly(1), 4) == payload[:1]
        await asyncio.sleep(1)
        await asyncio.gather(*(ping(i) for i in range(10, 18)))
        assert await asyncio.wait_for(r.readexactly(2 * len(payload) - 1), 45) == (payload * 2)[1:]
        assert await asyncio.wait_for(r.read(1), 4) == b''
        w.close()
        await wait_status('1', 20)
        assert (work/'client').read_text().count('SSTREAM searching') == 1
    except BaseException:
        for log in ('client', 'server'):
            if (work/log).exists():
                print((work/log).read_text()[-3200:], file=sys.stderr)
        raise
    finally:
        resume.set()
        target.close()
        for p in reversed(processes):
            if p.returncode is None:
                p.terminate()
            try:
                await asyncio.wait_for(p.wait(), 5)
            except asyncio.TimeoutError:
                p.kill()
                await p.wait()
        await asyncio.wait_for(target.wait_closed(), 4)
    assert all(p.returncode == 0 for p in processes)
    print('PASS: 1 -> interactive -> 6 -> 1, 2 MiB up, 4 MiB down, eight parallel TCP streams each way')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp)))
