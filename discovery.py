"""
Live Network Device Inventory MCP Server
Module 1: Network Discovery and Device Scanning
"""

import json
import socket
import subprocess
import time
import threading
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
import ipaddress
import netifaces
import nmap

# Import our safety module
from safety import NetworkSafety, ScanAuditor

# Windows-specific imports for ARP
import platform
if platform.system() == "Windows":
    import ctypes
    from ctypes import wintypes

@dataclass
class Device:
    """Device information structure"""
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    open_ports: List[int] = None
    os_guess: str = ""
    response_time_ms: float = 0.0
    last_seen: str = ""
    risk_level: str = "unknown"

    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []
        if not self.last_seen:
            self.last_seen = datetime.now().isoformat()

class NetworkDiscovery:
    """Main network discovery and scanning engine"""

    def __init__(self, config_file: str = "config.json"):
        self.config_file = config_file
        self.config = self.load_config()
        self.devices: Dict[str, Device] = {}
        self.scan_results = {}
        self.safety = NetworkSafety()
        self.auditor = ScanAuditor()

    def load_config(self) -> Dict:
        """Load configuration from JSON file"""
        default_config = {
            "scan_timeout": 5.0,
            "max_threads": 50,
            "port_scan_range": "22,23,53,80,135,139,443,445,993,995,1723,3389,5432,5900,8080",
            "ping_sweep_enabled": True,
            "arp_scan_enabled": True,
            "port_scan_enabled": True,
            "rate_limit_delay": 0.1
        }

        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
                return {**default_config, **config}
        except FileNotFoundError:
            # Create default config file
            with open(self.config_file, 'w') as f:
                json.dump(default_config, f, indent=2)
            return default_config

    def get_local_networks(self) -> List[Dict[str, str]]:
        """Discover local network interfaces and their subnets"""
        networks = []

        try:
            # Get all network interfaces
            interfaces = netifaces.interfaces()

            for interface in interfaces:
                addrs = netifaces.ifaddresses(interface)

                # Get IPv4 addresses
                if netifaces.AF_INET in addrs:
                    for addr_info in addrs[netifaces.AF_INET]:
                        ip = addr_info.get('addr')
                        netmask = addr_info.get('netmask')

                        if ip and netmask and not ip.startswith('127.'):
                            # Calculate network address
                            network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)

                            networks.append({
                                "interface": interface,
                                "ip": ip,
                                "netmask": netmask,
                                "network": str(network),
                                "cidr": str(network),
                                "type": "Ethernet" if "Ethernet" in interface else "Wireless" if "Wi-Fi" in interface else "Other"
                            })

        except Exception as e:
            print(f"Error discovering networks: {e}")
            # Fallback to common private networks
            networks = [
                {"interface": "Unknown", "ip": "192.168.1.1", "netmask": "255.255.255.0", "network": "192.168.1.0", "cidr": "192.168.1.0/24", "type": "Unknown"},
                {"interface": "Unknown", "ip": "10.0.0.1", "netmask": "255.255.255.0", "network": "10.0.0.0", "cidr": "10.0.0.0/24", "type": "Unknown"},
                {"interface": "Unknown", "ip": "172.16.0.1", "netmask": "255.255.255.0", "network": "172.16.0.0", "cidr": "172.16.0.0/24", "type": "Unknown"}
            ]

        return networks

    def ping_sweep(self, network: str) -> List[str]:
        """Perform ping sweep to identify live hosts"""
        live_hosts = []

        try:
            # Convert network to ipaddress object
            network_obj = ipaddress.IPv4Network(network, strict=False)

            print(f"[*] Starting ping sweep on {network}...")

            # Thread pool for concurrent pings
            threads = []
            results = {}

            def ping_host(ip_str):
                try:
                    # Windows ping command
                   参数 = subprocess.run(
                        ['ping', '-n', '1', '-w', str(int(self.config['scan_timeout'] * 1000)), ip_str],
                        capture_output=True,
                        text=True,
                        timeout=self.config['scan_timeout']
                    )

                    if 参数.returncode == 0:
                        results[ip_str] = True
                except Exception:
                    results[ip_str] = False

            # Limit threads to avoid overwhelming the network
            active_threads = []
            for ip in network_obj.hosts():
                ip_str = str(ip)

                # Start thread
                thread = threading.Thread(target=ping_host, args=(ip_str,))
                thread.start()
                active_threads.append(thread)

                # Limit concurrent threads
                if len(active_threads) >= self.config['max_threads']:
                    # Wait for some threads to complete
                    for t in active_threads:
                        if not t.is_alive():
                            t.join()
                            active_threads.remove(t)
                            break

                # Rate limiting
                time.sleep(self.config['rate_limit_delay'])

            # Wait for remaining threads
            for thread in active_threads:
                thread.join()

            # Collect results
            for ip_str, is_alive in results.items():
                if is_alive:
                    live_hosts.append(ip_str)

        except Exception as e:
            print(f"[!] Error during ping sweep: {e}")

        print(f"[+] Found {len(live_hosts)} live hosts via ping sweep")
        return live_hosts

    def arp_scan_windows(self, network: str) -> List[Dict[str, str]]:
        """Windows ARP scan using ARP table manipulation"""
        arp_results = []

        try:
            network_obj = ipaddress.IPv4Network(network, strict=False)

            print(f"[*] Starting ARP scan on {network}...")

            # First, ping all hosts to populate ARP table
            self.ping_sweep(network)

            # Get ARP table
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True)

            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    # Parse ARP table entry (Windows format)
                    if 'dynamic' in line.lower() or 'static' in line.lower():
                        parts = line.split()
                        if len(parts) >= 2:
                            ip = parts[0]
                            mac = parts[1]

                            # Validate IP is in our target network
                            try:
                                ip_obj = ipaddress.IPv4Address(ip)
                                if ip_obj in network_obj:
                                    arp_results.append({
                                        'ip': ip,
                                        'mac': mac
                                    })
                            except ipaddress.AddressValueError:
                                continue

        except Exception as e:
            print(f"[!] Error during ARP scan: {e}")

        print(f"[+] Found {len(arp_results)} hosts via ARP scan")
        return arp_results

    def port_scan_host(self, ip: str, ports: str) -> List[int]:
        """Scan specific ports on a host using nmap"""
        open_ports = []

        try:
            nm = nmap.PortScanner()

            # Perform port scan
            result = nm.scan(ip, ports, arguments='-sS -T4 --max-retries 1 --host-timeout 30s')

            if ip in nm.all_hosts():
                for proto in nm[ip].all_protocols():
                    ports = nm[ip][proto].keys()
                    for port in ports:
                        if nm[ip][proto][port]['state'] == 'open':
                            open_ports.append(port)

        except Exception as e:
            print(f"[!] Error during port scan of {ip}: {e}")

        return open_ports

    def get_hostname(self, ip: str) -> str:
        """Get hostname for IP address"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except socket.herror:
            return ""
        except Exception:
            return ""

    def scan_subnet(self, network: str) -> Dict[str, Device]:
        """Main scanning function for a subnet"""
        print(f"\n[*] Requested scan of subnet: {network}")

        # Safety check first
        can_scan, safety_message = self.safety.safe_scan_check(network)
        if not can_scan:
            self.auditor.log_safety_violation(network, safety_message)
            print(f"[!] SCAN BLOCKED: {safety_message}")
            return {}

        print(f"[*] Safety check passed: {safety_message}")
        print(f"[*] Starting scan of subnet: {network}")
        print(f"[*] Scan started at: {datetime.now().isoformat()}")

        # Log scan start
        self.auditor.log_scan_start(network, self.config)

        discovered_devices = {}
        scan_start_time = time.time()

        # Step 1: Ping sweep
        if self.config['ping_sweep_enabled']:
            live_hosts = self.ping_sweep(network)
        else:
            # Skip ping sweep, assume all hosts might be live
            network_obj = ipaddress.IPv4Network(network, strict=False)
            live_hosts = [str(ip) for ip in network_obj.hosts()]

        # Step 2: ARP scan for MAC addresses
        arp_results = {}
        if self.config['arp_scan_enabled']:
            arp_data = self.arp_scan_windows(network)
            arp_results = {item['ip']: item['mac'] for item in arp_data}

        # Step 3: Detailed device profiling
        print(f"[*] Starting detailed device profiling...")

        for ip in live_hosts:
            try:
                device = Device(ip=ip)

                # Get MAC address from ARP results
                if ip in arp_results:
                    device.mac = arp_results[ip]

                # Get hostname
                device.hostname = self.get_hostname(ip)

                # Port scanning
                if self.config['port_scan_enabled']:
                    device.open_ports = self.port_scan_host(ip, self.config['port_scan_range'])

                # Calculate response time (simple ping time)
                start_time = time.time()
                try:
                    socket.create_connection((ip, 80), timeout=2)
                    device.response_time_ms = (time.time() - start_time) * 1000
                except:
                    device.response_time_ms = -1  # Unreachable or filtered

                discovered_devices[ip] = device

                print(f"[+] Device found: {ip} | MAC: {device.mac} | Hostname: {device.hostname} | Ports: {len(device.open_ports)}")

                # Rate limiting between device scans
                time.sleep(self.config['rate_limit_delay'])

            except Exception as e:
                print(f"[!] Error scanning {ip}: {e}")

        # Update global devices dictionary
        self.devices.update(discovered_devices)

        scan_duration = time.time() - scan_start_time
        print(f"\n[*] Scan completed at: {datetime.now().isoformat()}")
        print(f"[*] Total devices discovered: {len(discovered_devices)}")
        print(f"[*] Scan duration: {scan_duration:.2f} seconds")

        # Log scan completion
        scan_results = {
            'devices': discovered_devices,
            'duration': scan_duration
        }
        self.auditor.log_scan_complete(network, scan_results)

        return discovered_devices

    def save_inventory(self, filename: str = None) -> str:
        """Save device inventory to JSON file"""
        if filename is None:
            filename = f"network_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        inventory_data = {
            "scan_metadata": {
                "timestamp": datetime.now().isoformat(),
                "total_devices": len(self.devices),
                "config": self.config
            },
            "devices": {ip: asdict(device) for ip, device in self.devices.items()}
        }

        with open(filename, 'w') as f:
            json.dump(inventory_data, f, indent=2)

        print(f"[+] Inventory saved to: {filename}")
        return filename

    def load_inventory(self, filename: str) -> bool:
        """Load device inventory from JSON file"""
        try:
            with open(filename, 'r') as f:
                inventory_data = json.load(f)

            self.devices = {
                ip: Device(**device_data)
                for ip, device_data in inventory_data.get("devices", {}).items()
            }

            print(f"[+] Loaded {len(self.devices)} devices from {filename}")
            return True

        except Exception as e:
            print(f"[!] Error loading inventory: {e}")
            return False

if __name__ == "__main__":
    # Demo usage
    discovery = NetworkDiscovery()

    # Show available networks
    print("=== Available Networks ===")
    networks = discovery.get_local_networks()
    for i, net in enumerate(networks):
        print(f"{i+1}. {net['interface']} - {net['cidr']} ({net['type']}) - IP: {net['ip']}")

    # Let user choose network (for demo, use first one)
    if networks:
        selected_network = networks[0]['cidr']
        print(f"\n[*] Scanning network: {selected_network}")

        # Perform scan
        devices = discovery.scan_subnet(selected_network)

        # Save results
        discovery.save_inventory()

        print("\n=== Scan Summary ===")
        print(f"Total devices found: {len(devices)}")
        for ip, device in devices.items():
            print(f"{ip} - {device.hostname} - {device.mac} - Ports: {device.open_ports}")
    else:
        print("No networks found for scanning.")