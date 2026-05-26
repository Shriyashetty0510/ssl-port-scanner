import socket
import json
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext


class PortScannerGUI:

    def __init__(self, root):
        self.root = root

        self.root.title("SSL Port Scanner")

        self.root.geometry("700x500")

        # Server IP
        tk.Label(root, text="Server IP:").pack()

        self.server_ip_entry = tk.Entry(root, width=40)
        self.server_ip_entry.pack()

        self.server_ip_entry.insert(0, "127.0.0.1")

        # Target Host
        tk.Label(root, text="Target Host:").pack()

        self.target_entry = tk.Entry(root, width=40)
        self.target_entry.pack()

        self.target_entry.insert(0, "scanme.nmap.org")

        # Ports
        tk.Label(root, text="Ports (comma separated):").pack()

        self.ports_entry = tk.Entry(root, width=40)
        self.ports_entry.pack()

        self.ports_entry.insert(0, "22,80,443")

        # SSL Ports
        tk.Label(root, text="SSL Ports:").pack()

        self.ssl_entry = tk.Entry(root, width=40)
        self.ssl_entry.pack()

        self.ssl_entry.insert(0, "443")

        # Scan Button
        self.scan_button = tk.Button(
            root,
            text="Start Scan",
            command=self.start_scan_thread
        )

        self.scan_button.pack(pady=10)

        # Output Box
        self.output_box = scrolledtext.ScrolledText(
            root,
            width=80,
            height=20
        )

        self.output_box.pack(pady=10)

    def start_scan_thread(self):
        thread = threading.Thread(target=self.send_scan_request)

        thread.daemon = True

        thread.start()

    def send_scan_request(self):

        try:
            server_ip = self.server_ip_entry.get().strip()

            target = self.target_entry.get().strip()

            ports_text = self.ports_entry.get().strip()

            ssl_ports_text = self.ssl_entry.get().strip()

            if not server_ip or not target:
                messagebox.showerror(
                    "Input Error",
                    "Server IP and Target Host required"
                )
                return

            # Convert ports safely
            try:
                ports = [
                    int(p.strip())
                    for p in ports_text.split(",")
                    if p.strip()
                ]

                ssl_ports = [
                    int(p.strip())
                    for p in ssl_ports_text.split(",")
                    if p.strip()
                ]

            except ValueError:
                messagebox.showerror(
                    "Input Error",
                    "Ports must be numbers separated by commas"
                )
                return

            request_data = {
                "target": target,
                "ports": ports,
                "ssl_ports": ssl_ports
            }

            self.output_box.delete(1.0, tk.END)

            self.output_box.insert(
                tk.END,
                "Connecting to server...\n"
            )

            # Connect
            client = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            )

            client.settimeout(10)

            try:
                client.connect((server_ip, 9999))

            except socket.timeout:
                self.output_box.insert(
                    tk.END,
                    "Connection timed out\n"
                )
                return

            except ConnectionRefusedError:
                self.output_box.insert(
                    tk.END,
                    "Server refused connection\n"
                )
                return

            except Exception as conn_error:
                self.output_box.insert(
                    tk.END,
                    f"Connection Error: {conn_error}\n"
                )
                return

            # Send request
            try:
                client.send(
                    json.dumps(request_data).encode()
                )

            except Exception as send_error:
                self.output_box.insert(
                    tk.END,
                    f"Send Error: {send_error}\n"
                )

                client.close()
                return

            # Receive response
            try:
                response = client.recv(65535).decode()

            except socket.timeout:
                self.output_box.insert(
                    tk.END,
                    "Server response timeout\n"
                )

                client.close()
                return

            except Exception as recv_error:
                self.output_box.insert(
                    tk.END,
                    f"Receive Error: {recv_error}\n"
                )

                client.close()
                return

            client.close()

            # Parse JSON
            try:
                results = json.loads(response)

            except json.JSONDecodeError:
                self.output_box.insert(
                    tk.END,
                    "Invalid JSON response from server\n"
                )

                return

            # Display Results
            self.output_box.insert(
                tk.END,
                "\n=== Scan Results ===\n\n"
            )

            for port, status in results.items():

                self.output_box.insert(
                    tk.END,
                    f"Port {port}: {status}\n"
                )

        except Exception as e:

            error_msg = str(e)

            self.output_box.after(
                0,
                lambda msg=error_msg:
                messagebox.showerror("Error", msg)
            )


if __name__ == "__main__":

    root = tk.Tk()

    app = PortScannerGUI(root)

    root.mainloop()