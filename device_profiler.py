"""
Module 2: Advanced Device Profiling
Enhances basic discovery with detailed device analysis, OS fingerprinting, and vendor identification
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
import nmap
import re
import requests
from urllib.parse import urljoin

# Import our safety module
from safety import NetworkSafety, ScanAuditor
from discovery import Device, NetworkDiscovery

@dataclass
class DeviceProfile:
    """Enhanced device profile with detailed information"""
    # Basic info (inherited from Device)
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    open_ports: List[int] = None
    os_guess: str = ""
    response_time_ms: float = 0.0
    last_seen: str = ""

    # Enhanced profiling data
    os_family: str = ""
    os_accuracy: int = 0
    os_generation: str = ""
    device_type: str = ""  # router, switch, server, workstation, mobile, IoT
    services: Dict[int, str] = None  # port -> service info
    banners: Dict[int, str] = None   # port -> banner text
    http_info: Dict[str, str] = None  # HTTP headers, title, server
    smb_info: Dict[str, str] = None   # SMB share info
    upnp_info: Dict[str, str] = None  # UPnP device info
    vulnerabilities: List[Dict] = None
    confidence_score: float = 0.0

    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []
        if self.services is None:
            self.services = {}
        if self.banners is None:
            self.banners = {}
        if self.http_info is None:
            self.http_info = {}
        if self.smb_info is None:
            self.smb_info = {}
        if self.upnp_info is None:
            self.upnp_info = {}
        if self.vulnerabilities is None:
            self.vulnerabilities = []
        if not self.last_seen:
            self.last_seen = datetime.now().isoformat()

class MACVendorDatabase:
    """MAC address vendor identification"""

    def __init__(self):
        self.vendors = {}
        self.load_vendor_database()

    def load_vendor_database(self):
        """Load MAC vendor database from OUI data"""
        # Common vendor prefixes for quick identification
        common_vendors = {
            "00:00:00": "Xerox Corporation",
            "00:1A:2B": "Private",
            "00:50:56": "VMware",
            "00:0C:29": "VMware",
            "00:05:69": "VMware",
            "08:00:27": "Oracle/VirtualBox",
            "52:54:00": "QEMU/KVM",
            "00:16:3E": "Xen Source",
            "00:1D:0F": "Apple",
            "28:CF:E9": "Apple",
            "A4:C3:61": "Apple",
            "40:A6:D9": "Apple",
            "B4:F0:AB": "Apple",
            "00:17:F2": "Apple",
            "00:0D:93": "Apple",
            "00:11:24": "Apple",
            "00:03:93": "Apple",
            "00:0A:95": "Apple",
            "00:05:02": "Apple",
            "00:1E:C2": "Apple",
            "00:23:12": "Apple",
            "00:23:DF": "Apple",
            "00:24:36": "Apple",
            "00:25:00": "Apple",
            "B8:27:EB": "Raspberry Pi Foundation",
            "DC:A6:32": "Raspberry Pi Foundation",
            "E4:5F:01": "Raspberry Pi Foundation",
            "B8:AE:ED": "Raspberry Pi Foundation",
            "00:1B:44": "Raspberry Pi Foundation",
            "00:D0:C9": "Intel Corporation",
            "00:AA:00": "Intel Corporation",
            "00:25:90": "Intel Corporation",
            "3C:97:0E": "Intel Corporation",
            "00:15:5D": "Microsoft Hyper-V",
            "00:15:5D": "Microsoft",
            "00:1D:D8": "Microsoft",
            "00:21:F6": "Microsoft",
            "00:22:64": "Microsoft",
            "00:23:AE": "Microsoft",
            "00:24:8C": "Microsoft",
            "00:50:25": "Microsoft",
            "00:A0:C9": "Microsoft",
            "08:00:27": "Oracle",
            "00:10:DB": "Acer",
            "00:11:43": "Acer",
            "00:12:79": "Acer",
            "00:13:8F": "Acer",
            "00:14:85": "Acer",
            "00:15:58": "Acer",
            "00:16:6E": "Acer",
            "00:17:C4": "Acer",
            "00:18:DE": "Acer",
            "00:1A:73": "Acer",
            "00:1C:BF": "Acer",
            "00:1D:72": "Acer",
            "00:21:70": "Acer",
            "00:22:43": "Acer",
            "00:23:54": "Acer",
            "00:24:2B": "Acer",
            "00:26:5E": "Acer",
            "00:E0:4C": "Acer",
            "88:AE:1D": "Acer",
            "F0:92:1C": "Acer",
            "70:5A:0F": "Acer",
            "00:90:F5": "Broadcom",
            "00:10:18": "Broadcom",
            "00:11:95": "Broadcom",
            "00:13:21": "Broadcom",
            "00:14:51": "Broadcom",
            "00:16:32": "Broadcom",
            "00:17:A4": "Broadcom",
            "00:18:B7": "Broadcom",
            "00:1A:43": "Broadcom",
            "00:1B:9E": "Broadcom",
            "00:1C:DF": "Broadcom",
            "00:1E:2A": "Broadcom",
            "00:90:4C": "Broadcom",
            "00:B0:D0": "Broadcom",
            "02:24:B5": "Broadcom",
            "04:18:B6": "Broadcom",
            "0C:8D:DB": "Broadcom",
            "10:7B:44": "Broadcom",
            "18:C7:7D": "Broadcom",
            "20:64:32": "Broadcom",
            "28:10:7B": "Broadcom",
            "38:F7:3D": "Broadcom",
            "44:A8:42": "Broadcom",
            "58:6D:8F": "Broadcom",
            "68:7F:74": "Broadcom",
            "70:5A:B6": "Broadcom",
            "78:4B:87": "Broadcom",
            "84:8B:CD": "Broadcom",
            "90:E2:BA": "Broadcom",
            "98:03:9B": "Broadcom",
            "A0:99:9B": "Broadcom",
            "B0:83:FE": "Broadcom",
            "B4:99:BA": "Broadcom",
            "C0:EA:E4": "Broadcom",
            "C8:3A:35": "Broadcom",
            "D0:C2:26": "Broadcom",
            "D4:BE:D9": "Broadcom",
            "E0:4F:43": "Broadcom",
            "E8:9F:6D": "Broadcom",
            "F0:1F:AF": "Broadcom",
            "F4:CE:46": "Broadcom",
            "F8:75:A4": "Broadcom"
        }

        self.vendors = common_vendors

    def get_vendor(self, mac: str) -> str:
        """Get vendor from MAC address"""
        if not mac or len(mac) < 8:
            return "Unknown"

        # Normalize MAC address format
        mac_clean = mac.upper().replace("-", ":")
        mac_parts = mac_clean.split(":")

        if len(mac_parts) >= 3:
            mac_prefix = ":".join(mac_parts[:3])
            return self.vendors.get(mac_prefix, "Unknown")

        return "Unknown"

class ServiceDetector:
    """Advanced service detection and banner grabbing"""

    def __init__(self, timeout: int = 5):
        self.timeout = timeout
        self.common_service_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Alt",
            8443: "HTTPS-Alt"
        }

    def grab_banner(self, ip: str, port: int) -> str:
        """Grab service banner from port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))

            if result == 0:
                # Send appropriate probe for different services
                if port in [80, 8080, 8000, 8888]:
                    sock.send(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
                elif port in [443, 8443]:
                    sock.send(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
                elif port == 21:
                    pass  # FTP servers send banner automatically
                elif port == 22:
                    pass  # SSH servers send banner automatically
                elif port == 25:
                    pass  # SMTP servers send banner automatically
                else:
                    sock.send(b"\r\n")

                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                sock.close()
                return banner

            sock.close()
            return ""

        except Exception:
            return ""

    def detect_http_service(self, ip: str, port: int) -> Dict[str, str]:
        """Detailed HTTP service detection"""
        http_info = {}

        try:
            # Try HTTP request
            url = f"http{'s' if port in [443, 8443] else ''}://{ip}:{port}"
            headers = {
                'User-Agent': 'Mozilla/5.0 (Network Scanner)',
                'Accept': '*/*'
            }

            try:
                response = requests.get(url, headers=headers, timeout=self.timeout, verify=False)
                http_info['status_code'] = str(response.status_code)
                http_info['server'] = response.headers.get('Server', 'Unknown')
                http_info['powered_by'] = response.headers.get('X-Powered-By', '')
                http_info['content_type'] = response.headers.get('Content-Type', '')

                # Extract title from HTML
                if 'text/html' in http_info['content_type']:
                    title_match = re.search(r'<title>(.*?)</title>', response.text, re.IGNORECASE)
                    if title_match:
                        http_info['title'] = title_match.group(1).strip()

            except requests.exceptions.RequestException:
                pass

        except Exception:
            pass

        return http_info

    def detect_service(self, ip: str, port: int) -> Tuple[str, str]:
        """Detect service and return (service_name, banner)"""
        service_name = self.common_service_ports.get(port, f"Unknown-{port}")
        banner = self.grab_banner(ip, port)

        # Analyze banner for more specific service identification
        if banner:
            banner_lower = banner.lower()

            if port == 22:
                if "openssh" in banner_lower:
                    service_name = "OpenSSH"
                elif "dropbear" in banner_lower:
                    service_name = "Dropbear SSH"
            elif port == 80 or port == 8080:
                if "apache" in banner_lower:
                    service_name = "Apache HTTP"
                elif "nginx" in banner_lower:
                    service_name = "Nginx"
                elif "iis" in banner_lower:
                    service_name = "Microsoft IIS"
            elif port == 443 or port == 8443:
                if "apache" in banner_lower:
                    service_name = "Apache HTTPS"
                elif "nginx" in banner_lower:
                    service_name = "Nginx HTTPS"
            elif port == 21:
                if "vsftpd" in banner_lower:
                    service_name = "vsftpd"
                elif "proftpd" in banner_lower:
                    service_name = "ProFTPD"
            elif port == 25:
                if "postfix" in banner_lower:
                    service_name = "Postfix SMTP"
                elif "sendmail" in banner_lower:
                    service_name = "Sendmail SMTP"

        return service_name, banner

class OSFingerprinter:
    """Operating System fingerprinting using various techniques"""

    def __init__(self):
        self.os_signatures = {
            "windows": {
                "ports": [135, 139, 445],
                "services": ["Microsoft RPC", "NetBIOS", "SMB"],
                "ttl_values": [128],
                "window_sizes": [8192, 65535],
                "keywords": ["microsoft", "windows"]
            },
            "linux": {
                "ports": [22, 80, 443],
                "services": ["OpenSSH", "Apache", "nginx"],
                "ttl_values": [64],
                "window_sizes": [5840, 5720, 65535],
                "keywords": ["linux", "ubuntu", "debian", "centos", "redhat"]
            },
            "macos": {
                "ports": [22, 80, 443, 548],
                "services": ["OpenSSH", "Apache", "AFP"],
                "ttl_values": [64],
                "window_sizes": [65535],
                "keywords": ["mac", "darwin", "apple"]
            },
            "network_device": {
                "ports": [23, 80, 443, 8080],
                "services": ["Telnet", "HTTP", "HTTPS"],
                "ttl_values": [64, 255],
                "keywords": ["cisco", "juniper", "netgear", "linksys", "asus"]
            }
        }

    def fingerprint_os(self, device: DeviceProfile) -> Tuple[str, str, int]:
        """Fingerprint operating system based on device characteristics"""
        os_guess = "Unknown"
        os_family = "Unknown"
        confidence = 0

        # Analyze open ports and services
        port_scores = {}
        for os_name, signature in self.os_signatures.items():
            score = 0
            matching_ports = set(device.open_ports) & set(signature["ports"])
            score += len(matching_ports) * 20

            # Check services
            for service in device.services.values():
                if any(sig_service.lower() in service.lower() for sig_service in signature["services"]):
                    score += 30

            # Check banners
            for banner in device.banners.values():
                if any(keyword.lower() in banner.lower() for keyword in signature["keywords"]):
                    score += 40

            port_scores[os_name] = score

        # Determine OS based on highest score
        if port_scores:
            best_os = max(port_scores, key=port_scores.get)
            best_score = port_scores[best_os]

            if best_score >= 50:
                os_family = best_os
                confidence = min(best_score, 100)

                # More specific OS guessing
                if best_os == "windows":
                    if "Windows Server" in str(device.banners):
                        os_guess = "Windows Server"
                    elif "Windows 10" in str(device.banners):
                        os_guess = "Windows 10"
                    else:
                        os_guess = "Windows"
                elif best_os == "linux":
                    if "Ubuntu" in str(device.banners):
                        os_guess = "Ubuntu Linux"
                    elif "CentOS" in str(device.banners):
                        os_guess = "CentOS Linux"
                    elif "Debian" in str(device.banners):
                        os_guess = "Debian Linux"
                    else:
                        os_guess = "Linux"
                elif best_os == "macos":
                    os_guess = "macOS"
                elif best_os == "network_device":
                    os_guess = "Network Device"

        return os_guess, os_family, confidence

class VulnerabilityScanner:
    """Basic vulnerability detection based on service versions and configurations"""

    def __init__(self):
        self.vulnerability_signatures = {
            "ssh_weak_versions": {
                "service": "SSH",
                "pattern": r"SSH-[\d\.]+-(OpenSSH_[1-6]\.|dropbear)",
                "severity": "Medium",
                "description": "SSH server version may have known vulnerabilities"
            },
            "apache_old_version": {
                "service": "Apache",
                "pattern": r"Apache/([1-2]\.[0-1]\.)",
                "severity": "High",
                "description": "Apache version may have known vulnerabilities"
            },
            "anonymous_ftp": {
                "service": "FTP",
                "pattern": r"anonymous.*allowed",
                "severity": "Low",
                "description": "Anonymous FTP access enabled"
            },
            "default_credentials": {
                "service": "HTTP",
                "pattern": r"(admin|root|password).*login",
                "severity": "High",
                "description": "Possible default credentials in use"
            }
        }

    def scan_vulnerabilities(self, device: DeviceProfile) -> List[Dict]:
        """Scan for basic vulnerabilities"""
        vulnerabilities = []

        for vuln_name, vuln_info in self.vulnerability_signatures.items():
            # Check relevant services and banners
            for port, service in device.services.items():
                if vuln_info["service"] in service:
                    banner = device.banners.get(port, "")
                    if re.search(vuln_info["pattern"], banner, re.IGNORECASE):
                        vulnerabilities.append({
                            "name": vuln_name,
                            "severity": vuln_info["severity"],
                            "description": vuln_info["description"],
                            "port": port,
                            "service": service,
                            "evidence": banner[:100]
                        })

        return vulnerabilities

class DeviceProfiler:
    """Main device profiling engine"""

    def __init__(self, config_file: str = "profiler_config.json"):
        self.config = self.load_config(config_file)
        self.safety = NetworkSafety()
        self.auditor = ScanAuditor()
        self.mac_db = MACVendorDatabase()
        self.service_detector = ServiceDetector(timeout=self.config['service_timeout'])
        self.os_fingerprinter = OSFingerprinter()
        self.vuln_scanner = VulnerabilityScanner()

    def load_config(self, config_file: str) -> Dict:
        """Load profiler configuration"""
        default_config = {
            "service_timeout": 5,
            "max_profile_threads": 20,
            "enable_http_detection": True,
            "enable_os_fingerprinting": True,
            "enable_vulnerability_scanning": True,
            "detailed_banner_grabbing": True,
            "http_user_agent": "Network Device Profiler 1.0"
        }

        try:
            with open(config_file, 'r') as f:
                config = json.load(f)
                return {**default_config, **config}
        except FileNotFoundError:
            with open(config_file, 'w') as f:
                json.dump(default_config, f, indent=2)
            return default_config

    def profile_device(self, device: Device) -> DeviceProfile:
        """Create detailed profile for a device"""
        print(f"[*] Profiling device: {device.ip}")

        # Convert to enhanced profile
        profile = DeviceProfile(
            ip=device.ip,
            mac=device.mac,
            hostname=device.hostname,
            vendor=device.vendor,
            open_ports=device.open_ports,
            os_guess=device.os_guess,
            response_time_ms=device.response_time_ms,
            last_seen=device.last_seen
        )

        # MAC vendor identification
        if profile.mac and not profile.vendor:
            profile.vendor = self.mac_db.get_vendor(profile.mac)

        # Service detection and banner grabbing
        if self.config['detailed_banner_grabbing']:
            for port in profile.open_ports:
                service_name, banner = self.service_detector.detect_service(profile.ip, port)
                profile.services[port] = service_name
                if banner:
                    profile.banners[port] = banner

                # HTTP-specific detection
                if self.config['enable_http_detection'] and port in [80, 443, 8080, 8443]:
                    http_info = self.service_detector.detect_http_service(profile.ip, port)
                    profile.http_info.update(http_info)

        # OS fingerprinting
        if self.config['enable_os_fingerprinting']:
            os_guess, os_family, confidence = self.os_fingerprinter.fingerprint_os(profile)
            profile.os_guess = os_guess
            profile.os_family = os_family
            profile.os_accuracy = confidence

        # Vulnerability scanning
        if self.config['enable_vulnerability_scanning']:
            profile.vulnerabilities = self.vuln_scanner.scan_vulnerabilities(profile)

        # Calculate confidence score
        profile.confidence_score = self._calculate_confidence(profile)

        print(f"[+] Profile completed: {profile.ip} - {profile.os_guess} ({profile.vendor})")
        return profile

    def _calculate_confidence(self, profile: DeviceProfile) -> float:
        """Calculate confidence score for device identification"""
        score = 0.0

        # MAC vendor identification
        if profile.vendor and profile.vendor != "Unknown":
            score += 20

        # Hostname resolution
        if profile.hostname:
            score += 15

        # Service identification
        identified_services = sum(1 for service in profile.services.values() if "Unknown" not in service)
        score += min(identified_services * 10, 30)

        # OS fingerprinting
        if profile.os_family != "Unknown":
            score += 25

        # HTTP information
        if profile.http_info:
            score += 10

        return min(score, 100.0)

    def profile_devices_batch(self, devices: Dict[str, Device]) -> Dict[str, DeviceProfile]:
        """Profile multiple devices concurrently"""
        profiles = {}

        print(f"[*] Starting batch profiling of {len(devices)} devices")

        # Thread pool for concurrent profiling
        def profile_worker(ip, device):
            try:
                profile = self.profile_device(device)
                profiles[ip] = profile
            except Exception as e:
                print(f"[!] Error profiling {ip}: {e}")

        threads = []
        active_threads = []

        for ip, device in devices.items():
            thread = threading.Thread(target=profile_worker, args=(ip, device))
            thread.start()
            threads.append(thread)
            active_threads.append(thread)

            # Limit concurrent threads
            if len(active_threads) >= self.config['max_profile_threads']:
                for t in active_threads:
                    if not t.is_alive():
                        t.join()
                        active_threads.remove(t)
                        break

            # Small delay between starting threads
            time.sleep(0.05)

        # Wait for remaining threads
        for thread in threads:
            thread.join()

        print(f"[+] Batch profiling completed: {len(profiles)} profiles created")
        return profiles

    def save_profiles(self, profiles: Dict[str, DeviceProfile], filename: str = None) -> str:
        """Save device profiles to JSON file"""
        if filename is None:
            filename = f"device_profiles_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        profile_data = {
            "profile_metadata": {
                "timestamp": datetime.now().isoformat(),
                "total_devices": len(profiles),
                "config": self.config
            },
            "profiles": {ip: asdict(profile) for ip, profile in profiles.items()}
        }

        with open(filename, 'w') as f:
            json.dump(profile_data, f, indent=2)

        print(f"[+] Device profiles saved to: {filename}")
        return filename

if __name__ == "__main__":
    # Demo usage
    profiler = DeviceProfiler()

    # Create a sample device for testing
    sample_device = Device(
        ip="192.168.1.1",
        mac="00:50:56:C0:00:08",
        hostname="router",
        open_ports=[80, 443, 22],
        response_time_ms=5.2
    )

    # Profile the device
    profile = profiler.profile_device(sample_device)

    print("\n=== Device Profile ===")
    print(f"IP: {profile.ip}")
    print(f"MAC: {profile.mac}")
    print(f"Vendor: {profile.vendor}")
    print(f"OS: {profile.os_guess}")
    print(f"Services: {profile.services}")
    print(f"Confidence: {profile.confidence_score}%")
    print(f"Vulnerabilities: {len(profile.vulnerabilities)}")