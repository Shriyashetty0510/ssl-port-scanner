\# SSL Port Scanner



A Python-based Client-Server Port Scanner with SSL/TLS support and Tkinter GUI.



\## Features



\- TCP Port Scanning

\- SSL/TLS Port Scanning

\- Client-Server Architecture

\- GUI using Tkinter

\- JSON-based Communication

\- Multithreading Support

\- Error Handling

\- Timeout Detection

\- SSL Handshake Verification



\---



\## Technologies Used



\- Python

\- Socket Programming

\- SSL Module

\- Tkinter

\- JSON

\- Threading



\---



\## Project Structure



```bash

ssl-port-scanner/

│

├── p1.py        # Server

├── s2.py        # GUI Client

├── README.md

└── .gitignore

```



\---



\## How It Works



1\. User enters:

&#x20;  - Target Host

&#x20;  - Ports

&#x20;  - SSL Ports



2\. GUI Client sends JSON request to Server.



3\. Server scans ports using socket programming.



4\. SSL ports are verified using TLS handshake.



5\. Results are returned and displayed in GUI.



\---



\## Port Status Meaning



| Status | Meaning |

|---|---|

| OPEN | Service is running on port |

| CLOSED | No service running |

| SSL OPEN | TLS/HTTPS supported |

| SSL ERROR | SSL not supported |

| FILTERED/TIMEOUT | Firewall or no response |

| HOST NOT FOUND | Invalid hostname |



\---



\## Example Scan



Target:

```text

google.com

```



Ports:

```text

80,443

```



Example Output:

```text

Port 80: OPEN

Port 443: OPEN

Port 443 (SSL): OPEN

```



\---



\## How To Run



\### Step 1 — Start Server



```bash

python p1.py

```



\### Step 2 — Run GUI Client



```bash

python s2.py

```



\---



\## Test Cases



\### Open Ports



```text

Target: google.com

Ports: 80,443

```



\### Closed Port



```text

Target: google.com

Ports: 65000

```



\### Invalid Host



```text

Target: abcd.invalidhost

```



\### SSL Error



```text

Target: example.com

SSL Port: 80

```



\---



\## Concepts Used



\- Computer Networks

\- Socket Programming

\- TCP Connections

\- SSL/TLS

\- Client-Server Model

\- Multithreading

\- GUI Programming



\---



\## Future Improvements



\- Range-based Port Scanning

\- Service Detection

\- Banner Grabbing

\- Network Mapping

\- Async Scanning

\- Export Scan Reports



\---



\## Author



Shriya Shetty

