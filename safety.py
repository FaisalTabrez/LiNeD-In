"""
Safety and Ethics Module for Network Scanning
Prevents accidental scanning of unauthorized networks and ensures responsible usage
"""

import ipaddress
import socket
import json
import os
from typing import List, Tuple, Dict, Optional
from datetime import datetime, timedelta

class NetworkSafety:
    """Safety mechanisms for responsible network scanning"""

    # Private IP ranges that are generally safe to scan
    PRIVATE_RANGES = [
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
        ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
        ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local
    ]

    # Known sensitive networks that should never be scanned without explicit permission
    SENSITIVE_RANGES = [
        ipaddress.IPv4Network("0.0.0.0/32"),  # Unspecified
        ipaddress.IPv4Network("255.255.255.255/32"),  # Broadcast
    ]

    # Common public services that might indicate external scanning
    SENSITIVE_PORTS = [22, 23, 53, 80, 443, 993, 995]

    def __init__(self, config_file: str = "safety_config.json"):
        self.config_file = config_file
        self.config = self.load_safety_config()
        self.scan_history = self.load_scan_history()

    def load_safety_config(self) -> Dict:
        """Load safety configuration"""
        default_config = {
            "require_confirmation": True,
            "max_scan_targets": 254,  # One class C network
            "rate_limit_delay": 0.1,
            "prevent_public_scanning": True,
            "log_all_scans": True,
            "scan_cooldown_minutes": 5,
            "allowed_networks": [],  # Explicitly allowed networks
            "blocked_networks": [],   # Explicitly blocked networks
            "warning_keywords": ["google", "amazon", "microsoft", "apple", "facebook"]
        }

        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
                return {**default_config, **config}
        except FileNotFoundError:
            with open(self.config_file, 'w') as f:
                json.dump(default_config, f, indent=2)
            return default_config

    def load_scan_history(self) -> List[Dict]:
        """Load scan history for cooldown tracking"""
        try:
            with open("scan_history.json", 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            return []

    def save_scan_history(self):
        """Save scan history"""
        with open("scan_history.json", 'w') as f:
            json.dump(self.scan_history, f, indent=2)

    def is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range"""
        try:
            ip_obj = ipaddress.IPv4Address(ip)
            return any(ip_obj in network for network in self.PRIVATE_RANGES)
        except ipaddress.AddressValueError:
            return False

    def is_public_ip(self, ip: str) -> bool:
        """Check if IP is public"""
        return not self.is_private_ip(ip)

    def validate_network_target(self, network: str) -> Tuple[bool, str]:
        """Validate if network is safe to scan"""
        try:
            network_obj = ipaddress.IPv4Network(network, strict=False)

            # Check if explicitly blocked
            for blocked in self.config['blocked_networks']:
                if network_obj.overlaps(ipaddress.IPv4Network(blocked)):
                    return False, f"Network {network} is explicitly blocked"

            # Check if explicitly allowed
            for allowed in self.config['allowed_networks']:
                if network_obj.overlaps(ipaddress.IPv4Network(allowed)):
                    return True, f"Network {network} is explicitly allowed"

            # Check size limits
            num_hosts = network_obj.num_addresses
            if num_hosts > self.config['max_scan_targets']:
                return False, f"Network too large: {num_hosts} hosts (max: {self.config['max_scan_targets']})"

            # Check for public IP scanning
            if self.config['prevent_public_scanning']:
                has_public_ips = False
                for ip in network_obj.hosts():
                    if self.is_public_ip(str(ip)):
                        has_public_ips = True
                        break

                if has_public_ips:
                    return False, f"Network {network} contains public IP addresses. Public scanning is disabled."

            # Check for sensitive ranges
            for sensitive in self.SENSITIVE_RANGES:
                if network_obj.overlaps(sensitive):
                    return False, f"Network {network} contains sensitive addresses"

            return True, f"Network {network} appears safe to scan"

        except Exception as e:
            return False, f"Invalid network format: {e}"

    def check_scan_cooldown(self, network: str) -> Tuple[bool, Optional[int]]:
        """Check if enough time has passed since last scan"""
        if not self.config['scan_cooldown_minutes']:
            return True, None

        now = datetime.now()
        cooldown = timedelta(minutes=self.config['scan_cooldown_minutes'])

        # Remove old entries
        self.scan_history = [
            entry for entry in self.scan_history
            if datetime.fromisoformat(entry['timestamp']) + cooldown > now
        ]

        # Check recent scans of same network
        for entry in self.scan_history:
            if entry['network'] == network:
                last_scan = datetime.fromisoformat(entry['timestamp'])
                if last_scan + cooldown > now:
                    wait_seconds = int((last_scan + cooldown - now).total_seconds())
                    return False, wait_seconds

        return True, None

    def log_scan_attempt(self, network: str, approved: bool, reason: str = ""):
        """Log scan attempt for audit trail"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "network": network,
            "approved": approved,
            "reason": reason
        }

        self.scan_history.append(entry)
        self.save_scan_history()

        if self.config['log_all_scans']:
            print(f"[SAFETY] Scan {'APPROVED' if approved else 'DENIED'}: {network} - {reason}")

    def get_user_confirmation(self, network: str, scan_details: Dict) -> bool:
        """Get user confirmation for scanning"""
        if not self.config['require_confirmation']:
            return True

        print("\n" + "="*60)
        print("🔍 NETWORK SCAN CONFIRMATION REQUIRED")
        print("="*60)
        print(f"Target Network: {network}")
        print(f"Expected Hosts: {scan_details.get('num_hosts', 'Unknown')}")
        print(f"Scan Type: {scan_details.get('scan_type', 'Standard')}")
        print(f"Ports to Scan: {scan_details.get('ports', 'Common ports')}")

        # Safety warnings
        warnings = []

        if scan_details.get('has_public_ips', False):
            warnings.append("⚠️  Contains public IP addresses")

        if scan_details.get('num_hosts', 0) > 100:
            warnings.append("⚠️  Large network - may take significant time")

        if warnings:
            print("\n⚠️  WARNINGS:")
            for warning in warnings:
                print(f"  {warning}")

        print("\n" + "-"*60)
        print("IMPORTANT:")
        print("• Only scan networks you own or have permission to scan")
        print("• Scanning without authorization may be illegal")
        print("• This tool logs all scan activity")
        print("-"*60)

        while True:
            response = input("\nDo you want to proceed with this scan? (yes/no): ").strip().lower()
            if response in ['yes', 'y']:
                return True
            elif response in ['no', 'n']:
                return False
            else:
                print("Please enter 'yes' or 'no'")

    def analyze_scan_risks(self, network: str) -> Dict:
        """Analyze potential risks of scanning the target network"""
        try:
            network_obj = ipaddress.IPv4Network(network, strict=False)

            risks = {
                "risk_level": "low",
                "warnings": [],
                "recommendations": [],
                "num_hosts": network_obj.num_addresses,
                "has_public_ips": False,
                "scan_type": "Standard"
            }

            # Check for public IPs
            public_count = 0
            for ip in network_obj.hosts():
                if self.is_public_ip(str(ip)):
                    public_count += 1

            if public_count > 0:
                risks["has_public_ips"] = True
                risks["risk_level"] = "high"
                risks["warnings"].append(f"Contains {public_count} public IP addresses")
                risks["recommendations"].append("Ensure you have permission to scan public IPs")

            # Check network size
            if risks["num_hosts"] > 1000:
                risks["risk_level"] = "high"
                risks["warnings"].append("Very large network")
                risks["recommendations"].append("Consider scanning a smaller subnet first")
            elif risks["num_hosts"] > 254:
                risks["risk_level"] = "medium"
                risks["warnings"].append("Large network")
                risks["recommendations"].append("Scan may take considerable time")

            # Check for common patterns that might indicate external networks
            network_str = str(network_obj)
            for keyword in self.config['warning_keywords']:
                if keyword.lower() in network_str.lower():
                    risks["risk_level"] = "high"
                    risks["warnings"].append(f"Network contains '{keyword}' - possible external service")
                    risks["recommendations"].append("Verify this is your authorized network")

            return risks

        except Exception as e:
            return {
                "risk_level": "unknown",
                "warnings": [f"Error analyzing network: {e}"],
                "recommendations": ["Verify network format"],
                "num_hosts": 0,
                "has_public_ips": False,
                "scan_type": "Unknown"
            }

    def safe_scan_check(self, network: str) -> Tuple[bool, str]:
        """Comprehensive safety check before scanning"""
        # Validate network format
        is_valid, message = self.validate_network_target(network)
        if not is_valid:
            return False, f"Network validation failed: {message}"

        # Check cooldown
        can_scan, wait_time = self.check_scan_cooldown(network)
        if not can_scan:
            return False, f"Please wait {wait_time} seconds before scanning {network} again"

        # Analyze risks
        risks = self.analyze_scan_risks(network)

        # Get user confirmation if required
        if self.config['require_confirmation']:
            if not self.get_user_confirmation(network, risks):
                self.log_scan_attempt(network, False, "User declined confirmation")
                return False, "Scan cancelled by user"

        # Log approved scan
        self.log_scan_attempt(network, True, f"Risk level: {risks['risk_level']}")

        return True, f"Scan approved for {network} (Risk: {risks['risk_level']})"

class ScanAuditor:
    """Audit and logging functionality for scan operations"""

    def __init__(self, log_file: str = "scan_audit.log"):
        self.log_file = log_file

    def log_scan_start(self, network: str, scan_config: Dict):
        """Log the start of a scan operation"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event": "scan_start",
            "network": network,
            "config": scan_config,
            "user": os.getenv('USERNAME', 'unknown'),  # Windows username
            "pid": os.getpid()
        }

        self._write_log_entry(log_entry)
        print(f"[AUDIT] Scan started: {network}")

    def log_scan_complete(self, network: str, results: Dict):
        """Log the completion of a scan operation"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event": "scan_complete",
            "network": network,
            "devices_found": len(results.get('devices', {})),
            "scan_duration_seconds": results.get('duration', 0),
            "user": os.getenv('USERNAME', 'unknown'),
            "pid": os.getpid()
        }

        self._write_log_entry(log_entry)
        print(f"[AUDIT] Scan completed: {network} - {log_entry['devices_found']} devices found")

    def log_safety_violation(self, network: str, violation: str):
        """Log safety violations or blocked attempts"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event": "safety_violation",
            "network": network,
            "violation": violation,
            "user": os.getenv('USERNAME', 'unknown'),
            "pid": os.getpid()
        }

        self._write_log_entry(log_entry)
        print(f"[AUDIT] SAFETY VIOLATION: {network} - {violation}")

    def _write_log_entry(self, entry: Dict):
        """Write entry to log file"""
        try:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(entry) + '\n')
        except Exception as e:
            print(f"[!] Failed to write audit log: {e}")

if __name__ == "__main__":
    # Demo safety checks
    safety = NetworkSafety()

    print("=== Network Safety Demo ===")

    # Test networks
    test_networks = [
        "192.168.1.0/24",  # Private - should be safe
        "8.8.8.0/24",      # Public - should be blocked
        "10.0.0.0/8",      # Private large - should warn
    ]

    for network in test_networks:
        print(f"\nTesting: {network}")
        can_scan, message = safety.safe_scan_check(network)
        print(f"Result: {'✓ ALLOWED' if can_scan else '✗ BLOCKED'} - {message}")

        if not can_scan:
            auditor = ScanAuditor()
            auditor.log_safety_violation(network, message)