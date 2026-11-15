#!/usr/bin/env python3
"""简单的 HTTP/HTTPS 代理服务器（线程池版，防线程耗尽）"""

import socket
import sys
import os
import argparse
import logging
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
import threading

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ProxyHandler:
    def __init__(self, client_socket, client_addr):
        self.client_socket = client_socket
        self.client_addr = client_addr
        self.buffer_size = 65536
        self.timeout = 60

    def handle(self):
        try:
            self.client_socket.settimeout(self.timeout)
            request = self.client_socket.recv(self.buffer_size)
            if not request:
                return

            first_line = request.split(b'\n')[0].decode('utf-8', errors='ignore')
            parts = first_line.split()
            if len(parts) < 2:
                return

            method, url = parts[0], parts[1]
            logger.info(f"{self.client_addr} - {method} {url}")

            if method == 'CONNECT':
                self.handle_connect(url)
            else:
                self.handle_http(request, url)

        except Exception as e:
            logger.error(f"处理请求时出错: {e}")
        finally:
            try:
                self.client_socket.close()
            except Exception:
                pass

    def handle_http(self, request, url):
        parsed = urlparse(url if '://' in url else 'http://' + url)
        host = parsed.hostname
        port = parsed.port or 80
        path = (parsed.path or '/') + (('?' + parsed.query) if parsed.query else '')

        lines = request.decode('utf-8', errors='ignore').split('\n')
        sp = lines[0].split()
        lines[0] = f"{sp[0]} {path} {sp[2] if len(sp) > 2 else 'HTTP/1.1'}"
        modified = '\n'.join(lines).encode('utf-8')

        target_socket = None
        try:
            target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target_socket.settimeout(self.timeout)
            target_socket.connect((host, port))
            target_socket.sendall(modified)
            self.forward_data(target_socket, self.client_socket)
        except Exception as e:
            logger.error(f"转发 HTTP 请求时出错: {e}")
        finally:
            if target_socket:
                try:
                    target_socket.close()
                except Exception:
                    pass

    def handle_connect(self, url):
        host, _, port_s = url.partition(':')
        port = int(port_s or 443)

        target_socket = None
        try:
            target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target_socket.settimeout(self.timeout)
            target_socket.connect((host, port))
            target_socket.settimeout(None)
            self.client_socket.settimeout(None)

            self.client_socket.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.forward_bidirectional(self.client_socket, target_socket)
        except Exception as e:
            logger.error(f"建立 CONNECT 隧道时出错: {e}")
            try:
                self.client_socket.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
        finally:
            if target_socket:
                try:
                    target_socket.close()
                except Exception:
                    pass

    def forward_bidirectional(self, s1, s2):
        t1 = threading.Thread(target=self.forward_data, args=(s1, s2), daemon=True)
        t2 = threading.Thread(target=self.forward_data, args=(s2, s1), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        for s in (s1, s2):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        t2.join()

    def forward_data(self, source, destination):
        try:
            while True:
                data = source.recv(self.buffer_size)
                if not data:
                    break
                destination.sendall(data)
        except Exception:
            pass


class ProxyServer:
    def __init__(self, host='0.0.0.0', port=18889, max_workers=200):
        self.host = host
        self.port = port
        self.server_socket = None
        self.pool = ThreadPoolExecutor(max_workers=max_workers)

    def start(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(200)
            logger.info(f"代理服务器启动在 {self.host}:{self.port} (max_workers={self.pool._max_workers})")

            while True:
                client_socket, client_addr = self.server_socket.accept()
                handler = ProxyHandler(client_socket, client_addr)
                self.pool.submit(handler.handle)

        except KeyboardInterrupt:
            logger.info("正在关闭服务器...")
        except Exception as e:
            logger.error(f"服务器错误: {e}")
        finally:
            self.pool.shutdown(wait=False)
            if self.server_socket:
                self.server_socket.close()


def main():
    parser = argparse.ArgumentParser(description='HTTP 代理服务器')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=5000)
    parser.add_argument('--workers', type=int, default=200, help='最大并发线程数')
    parser.add_argument('--debug', action='store_true')
    args = parser.parse_args()

    # 优先使用环境变量 PORT（Infrlo / 大多数云平台都会注入）
    port = args.port or int(os.environ.get("PORT", 18889))

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    ProxyServer(args.host, port, args.workers).start()


if __name__ == '__main__':
    main()