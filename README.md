# Network Scanner

A multithreaded TCP port scanner written in Python.

## Features
- TCP port scanning using sockets
- Multithreaded scanning for speed
- Service name detection
- Command-line interface
- Tested on Kali Linux against Metasploitable 2

## Usage

```bash
python3 fast_scan.py --host <target-ip> --start 1 --end 1024 --threads 200 --timeout 1
