import asyncio
import os
import uuid
import socket
import base64
import struct
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

app = FastAPI()

def load_key() -> bytes:
    """从环境变量 U12345 读取 UUID (其中的 * 替换为 -), 返回 16 字节"""
    value = os.environ.get("U12345", "").strip().replace("*", "-")
    try:
        return uuid.UUID(value).bytes
    except ValueError:
        # 不输出变量值, 避免密钥进入日志
        raise RuntimeError("环境变量 U12345 未设置或不是合法 UUID") from None


UUID_KEY = load_key()

# 拨号超时时间（秒）
DIAL_TIMEOUT = 1.5

# 回退代理地址和端口（对应 JS 中的 connIp 和 port，不需要可留空）
FALLBACK_IP = ""  # 例如: "1.2.3.4"
FALLBACK_PORT = 0  # 例如: 443
# ========================================================


def parse_header(data: bytes, key: bytes):
    """解析协议头部"""
    if len(data) < 24:
        return None

    request_key = data[1:17]
    if request_key != key:
        return None

    p = 18 + data[17]
    if p >= len(data):
        return None

    cmd = data[p]
    p += 1
    if cmd not in (1, 2):
        return None
    if p + 3 > len(data):
        return None

    port = (data[p] << 8) | data[p + 1]
    p += 2

    addr_type = data[p]
    p += 1
    host = None

    if addr_type == 1:  # IPv4
        if p + 4 > len(data):
            return None
        host = ".".join(str(b) for b in data[p : p + 4])
        p += 4
    elif addr_type == 2:  # Domain
        if p >= len(data):
            return None
        length = data[p]
        p += 1
        if p + length > len(data):
            return None
        host = data[p : p + length].decode("utf-8", errors="ignore")
        p += length
    elif addr_type == 3:  # IPv6
        if p + 16 > len(data):
            return None
        parts = []
        for i in range(8):
            val = (data[p + i * 2] << 8) | data[p + i * 2 + 1]
            parts.append(format(val, "x"))
        host = ":".join(parts)
        p += 16
    else:
        return None

    if not host:
        return None

    return {
        "version": data[0],
        "udp": cmd == 2,
        "host": host,
        "port": port,
        "payload": data[p:],
    }


def decode_early(value: str, key: bytes):
    """解码 Sec-WebSocket-Protocol 中的早期数据"""
    if not value:
        return None
    try:
        val_fixed = value.replace("-", "+").replace("_", "/")
        padding = len(val_fixed) % 4
        if padding:
            val_fixed += "=" * (4 - padding)
        data = base64.b64decode(val_fixed)
        if len(data) < 18:
            return None
        if data[1:17] != key:
            return None
        return data
    except Exception:
        return None


async def dial_target(host: str, port: int, payload: bytes = None):
    """带超时限制的 TCP 拨号"""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=DIAL_TIMEOUT
        )
        try:
            writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        if payload:
            writer.write(payload)
            await writer.drain()
        return reader, writer
    except Exception as e:
        raise e


@app.get("/diag")
async def diag():
    """诊断：容器出站 DNS/建连/下载速度"""
    import time
    import ssl
    out = {}
    loop = asyncio.get_running_loop()
    t = time.time()
    try:
        await asyncio.wait_for(loop.getaddrinfo("www.cloudflare.com", 443), 5)
        out["dns_ms"] = int((time.time() - t) * 1000)
    except Exception as e:
        out["dns_ms"] = "ERR " + repr(e)[:60]
    for name, host, port in (("tcp_1.1.1.1:443", "1.1.1.1", 443), ("tcp_8.8.4.4:53", "8.8.4.4", 53)):
        t = time.time()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            out[name + "_ms"] = int((time.time() - t) * 1000)
            w.close()
        except Exception as e:
            out[name + "_ms"] = "ERR " + repr(e)[:60]
    import socket as _sk
    for fam, nm in ((_sk.AF_INET, "dial_v4_ms"), (_sk.AF_INET6, "dial_v6_ms")):
        t = time.time()
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo("www.cloudflare.com", 80, family=fam, type=_sk.SOCK_STREAM), 5)
            _, w = await asyncio.wait_for(asyncio.open_connection(infos[0][4][0], 80), 5)
            out[nm] = int((time.time() - t) * 1000)
            w.close()
        except Exception as e:
            out[nm] = "ERR " + repr(e)[:50]
    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection("speed.cloudflare.com", 443, ssl=ssl.create_default_context()), 8)
        w.write(b"GET /__down?bytes=5000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
        await w.drain()
        total = 0
        t1 = time.time()
        while time.time() - t1 < 8:
            c = await asyncio.wait_for(r.read(65536), 8)
            if not c:
                break
            total += len(c)
        dt = max(time.time() - t1, 0.001)
        out["down_bytes"] = total
        out["down_sec"] = round(dt, 2)
        out["down_Mbps"] = round(total * 8 / dt / 1e6, 2)
        w.close()
    except Exception as e:
        out["down"] = "ERR " + repr(e)[:80]
    return out


@app.websocket("/{path:path}")
async def websocket_endpoint(websocket: WebSocket, path: str = ""):
    await websocket.accept()

    early_header = websocket.headers.get("sec-websocket-protocol", "")
    key = UUID_KEY

    remote_reader = None
    remote_writer = None
    dns_writer = None
    connecting = False
    queue = []
    session_lock = asyncio.Lock()

    async def send_ws(data: bytes):
        try:
            await websocket.send_bytes(data)
        except Exception:
            pass

    async def close_all():
        nonlocal remote_writer, dns_writer
        try:
            if remote_writer:
                remote_writer.close()
                await remote_writer.wait_closed()
        except Exception:
            pass
        try:
            if dns_writer:
                dns_writer.close()
                await dns_writer.wait_closed()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass

    async def via_proxy(payload: bytes):
        nonlocal remote_reader, remote_writer
        if not FALLBACK_IP or not FALLBACK_PORT:
            raise Exception("ip or port param not set")
        remote_reader, remote_writer = await dial_target(
            FALLBACK_IP, FALLBACK_PORT, payload
        )

    async def pump(reader, response_header: bytes, retry_func=None):
        received = False
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                received = True
                if response_header:
                    data_to_send = response_header + chunk
                    response_header = None
                else:
                    data_to_send = chunk
                await send_ws(data_to_send)
        except Exception:
            pass

        if not received and retry_func:
            try:
                await retry_func()
                # 递归继续 pump
                await pump(remote_reader, None, None)
                return
            except Exception:
                pass

        await close_all()

    async def handle_tcp(h, response_header):
        nonlocal remote_reader, remote_writer
        try:
            remote_reader, remote_writer = await dial_target(
                h["host"], h["port"], h["payload"]
            )
            # 启动后台任务处理远程读取
            asyncio.create_task(
                pump(
                    remote_reader,
                    response_header,
                    lambda: via_proxy(h["payload"]),
                )
            )
        except Exception:
            try:
                await via_proxy(h["payload"])
                asyncio.create_task(pump(remote_reader, response_header, None))
            except Exception:
                await close_all()

    async def handle_dns(chunk: bytes, response_header: bytes):
        nonlocal dns_writer
        try:
            if not dns_writer:
                dns_reader, dns_writer = await asyncio.open_connection(
                    "8.8.4.4", 53
                )

                async def dns_pump():
                    try:
                        resp = response_header
                        while True:
                            data = await dns_reader.read(8192)
                            if not data:
                                break
                            if resp:
                                await send_ws(resp + data)
                                resp = None
                            else:
                                await send_ws(data)
                    except Exception:
                        pass

                asyncio.create_task(dns_pump())

            dns_writer.write(chunk)
            await dns_writer.drain()
        except Exception:
            pass

    async def on_data(buf: bytes):
        nonlocal connecting, remote_writer, queue

        if remote_writer:
            remote_writer.write(buf)
            await remote_writer.drain()
            return

        if connecting:
            queue.append(buf)
            return

        h = parse_header(buf, key)
        if not h:
            raise Exception("bad header")

        response_header = bytes([h["version"], 0])

        if h["udp"]:
            if h["port"] != 53:
                raise Exception("only udp/53 is supported")
            await handle_dns(h["payload"], response_header)
            return

        connecting = True
        try:
            await handle_tcp(h, response_header)
            connecting = False

            while remote_writer and queue:
                remote_writer.write(queue.pop(0))
                await remote_writer.drain()
        except Exception as e:
            connecting = False
            await close_all()
            raise e

    # 处理早期数据 (early data)
    early_data = decode_early(early_header, key)
    if early_data:
        async with session_lock:
            await on_data(early_data)

    try:
        while True:
            message = await websocket.receive()
            if "bytes" in message:
                data = message["bytes"]
                async with session_lock:
                    await on_data(data)
            elif "text" in message:
                # 忽略纯文本，只处理二进制
                continue
    except WebSocketDisconnect:
        await close_all()
    except Exception:
        await close_all()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
