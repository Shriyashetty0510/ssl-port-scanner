import socket
import ssl
import json

def check_port_open(host, port):
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            return s.connect_ex((host, port)) == 0
    except:
        return False

def handle_raw_connection(client_socket):
    try:
        request = client_socket.recv(4096).decode()
        data = json.loads(request)
        target = data['target']
        ports = data.get('ports', [])
        ssl_ports = data.get('ssl_ports', [])

        results = {
            "target": target,
            "port_scan_results": {port: "Open" if check_port_open(target, port) else "Closed" for port in ports},
            "ssl_port_scan_results": {port: "Open" if check_port_open(target, port) else "Closed" for port in ssl_ports}
        }

        client_socket.send(json.dumps(results, indent=2).encode())
    except Exception as e:
        client_socket.send(f"Error: {str(e)}".encode())
    finally:
        client_socket.close()

def handle_ssl_connection(sock, ssl_context):
    with ssl_context.wrap_socket(sock, server_side=True) as ssl_client:
        try:
            request = ssl_client.recv(4096).decode()
            data = json.loads(request)
            target = data['target']
            ssl_ports = data.get('ssl_ports', [])

            results = {
                "target": target,
                "ssl_port_scan_results": {port: "Open" if check_port_open(target, port) else "Closed" for port in ssl_ports}
            }

            ssl_client.send(json.dumps(results, indent=2).encode())
        except Exception as e:
            ssl_client.send(f"Error: {str(e)}".encode())

def start_server(host, raw_port, ssl_ports):
    raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_socket.bind((host, raw_port))
    raw_socket.listen(5)
    print(f"Raw server listening on {host}:{raw_port}")

    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certfile='cert.pem', keyfile='key.pem')

    ssl_sockets = {}
    for ssl_port in ssl_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind((host, ssl_port))
        s.listen(5)
        ssl_sockets[ssl_port] = s
        print(f"SSL server listening on {host}:{ssl_port}")

    while True:
        client_socket, addr = raw_socket.accept()
        print(f"Raw connection from {addr}")
        handle_raw_connection(client_socket)

        for ssl_port, s in ssl_sockets.items():
            s.settimeout(1)
            try:
                ssl_client, ssl_addr = s.accept()
                print(f"SSL connection from {ssl_addr}")
                handle_ssl_connection(ssl_client, context)
            except socket.timeout:
                continue

if __name__ == "__main__":
    start_server("127.0.0.1", 9999, [443])
