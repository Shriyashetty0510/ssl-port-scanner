import socket
import threading
import ssl
import json


def scan_port(target, port, use_ssl=False):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)

        if use_ssl:
            context = ssl.create_default_context()

            secure_sock = context.wrap_socket(
                sock,
                server_hostname=target
            )

            result = secure_sock.connect_ex((target, port))
            secure_sock.close()

        else:
            result = sock.connect_ex((target, port))
            sock.close()

        if result == 0:
            return "OPEN"
        else:
            return "CLOSED"

    except socket.timeout:
        return "FILTERED/TIMEOUT"

    except ssl.SSLError:
        return "SSL ERROR"

    except socket.gaierror:
        return "HOST NOT FOUND"

    except Exception as e:
        return f"ERROR: {str(e)}"


def handle_client(client_socket):
    try:
        data = client_socket.recv(65535).decode()

        if not data:
            client_socket.close()
            return

        request = json.loads(data)

        target = request.get("target")
        ports = request.get("ports", [])
        ssl_ports = request.get("ssl_ports", [])

        results = {}

        # Normal scan
        for port in ports:
            results[str(port)] = scan_port(target, port)

        # SSL scan
        for port in ssl_ports:
            results[f"{port} (SSL)"] = scan_port(
                target,
                port,
                use_ssl=True
            )

        client_socket.send(json.dumps(results).encode())

    except json.JSONDecodeError:
        error = {"error": "Invalid JSON received"}
        client_socket.send(json.dumps(error).encode())

    except Exception as e:
        error = {"error": str(e)}
        client_socket.send(json.dumps(error).encode())

    finally:
        client_socket.close()


def start_server(host="127.0.0.1", port=9999):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((host, port))

    server.listen(5)

    print(f"[+] Server listening on {host}:{port}")

    while True:
        client_socket, addr = server.accept()

        print(f"[+] Connection from {addr}")

        thread = threading.Thread(
            target=handle_client,
            args=(client_socket,)
        )

        thread.daemon = True
        thread.start()


if __name__ == "__main__":
    start_server()