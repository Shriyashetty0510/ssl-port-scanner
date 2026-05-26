import socket
import ssl
import json
import tkinter as tk
from tkinter import messagebox, scrolledtext
import threading

class PortScannerClientGUI:
    def __init__(self, master):  # Fixed from _init_
        self.master = master
        master.title("Port Scanner Client")

        # GUI layout
        tk.Label(master, text="Server IP:").grid(row=0, column=0, sticky="e")
        self.server_entry = tk.Entry(master)
        self.server_entry.insert(0, "127.0.0.1")
        self.server_entry.grid(row=0, column=1, pady=2)

        tk.Label(master, text="Target Host:").grid(row=1, column=0, sticky="e")
        self.target_entry = tk.Entry(master)
        self.target_entry.insert(0, "scanme.nmap.org")
        self.target_entry.grid(row=1, column=1, pady=2)

        tk.Label(master, text="Ports (e.g., 22,80,100-105):").grid(row=2, column=0, sticky="e")
        self.ports_entry = tk.Entry(master)
        self.ports_entry.insert(0, "22,80")
        self.ports_entry.grid(row=2, column=1, pady=2)

        tk.Label(master, text="SSL Ports (e.g., 443,8443):").grid(row=3, column=0, sticky="e")
        self.ssl_entry = tk.Entry(master)
        self.ssl_entry.insert(0, "443")
        self.ssl_entry.grid(row=3, column=1, pady=2)

        self.scan_button = tk.Button(master, text="Start Scan", command=self.start_scan)
        self.scan_button.grid(row=4, columnspan=2, pady=6)

        self.output_box = scrolledtext.ScrolledText(master, height=15, width=60)
        self.output_box.grid(row=5, column=0, columnspan=2, padx=10, pady=10)

    def parse_ports(self, port_input):
        ports = set()
        for part in port_input.split(','):
            if '-' in part:
                try:
                    start, end = map(int, part.split('-'))
                    ports.update(range(start, end + 1))
                except ValueError:
                    continue
            else:
                try:
                    ports.add(int(part))
                except ValueError:
                    continue
        return sorted(ports)

    def start_scan(self):
        threading.Thread(target=self._scan_thread, daemon=True).start()

    def _scan_thread(self):
        server_ip = self.server_entry.get()
        target = self.target_entry.get()
        ports_input = self.ports_entry.get()
        ssl_ports_input = self.ssl_entry.get()

        try:
            port_list = self.parse_ports(ports_input)
            ssl_list = self.parse_ports(ssl_ports_input) if ssl_ports_input.strip() else []

            request = {
                "target": target,
                "ports": port_list,
                "ssl_ports": ssl_list
            }

            request_message = json.dumps(request).encode()

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
                client_socket.connect((server_ip, 9999))  # Ensure this matches server port
                client_socket.send(request_message)
                response = client_socket.recv(8192).decode()

            for ssl_port in ssl_list:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with socket.create_connection((server_ip, ssl_port), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=server_ip) as ssl_client:
                        ssl_client.send(request_message)
                        ssl_response = ssl_client.recv(8192).decode()
                        response += f"\n\n[SSL Port {ssl_port} Result]\n{ssl_response}"

            self.output_box.after(0, lambda: self.display_output(response))

        except Exception as e:
            self.output_box.after(0, lambda: messagebox.showerror("Error", str(e)))

    def display_output(self, output):
        self.output_box.delete('1.0', tk.END)
        self.output_box.insert(tk.END, output)

if __name__ == "__main__":
    root = tk.Tk()
    gui = PortScannerClientGUI(root)
    root.mainloop()
