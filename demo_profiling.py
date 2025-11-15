"""
Demo Script: Module 1 + 2 Integration
Shows the complete workflow from network discovery to device profiling with safety features
"""

import json
import time
from datetime import datetime
from discovery import NetworkDiscovery
from device_profiler import DeviceProfiler
from safety import NetworkSafety

def main():
    print("="*80)
    print("🔍 LIVE NETWORK DEVICE INVENTORY - DEMO")
    print("Module 1: Discovery + Module 2: Device Profiling + Safety Features")
    print("="*80)

    # Initialize components
    discovery = NetworkDiscovery()
    profiler = DeviceProfiler()
    safety = NetworkSafety()

    # Show available networks
    print("\n📍 AVAILABLE NETWORKS:")
    networks = discovery.get_local_networks()

    if not networks:
        print("❌ No networks detected. Please check your network configuration.")
        return

    for i, net in enumerate(networks):
        print(f"{i+1:2d}. {net['interface']:<15} | {net['cidr']:<18} | {net['type']:<10} | IP: {net['ip']}")

    # Safety demo
    print(f"\n🛡️  SAFETY DEMO - Testing various networks:")
    test_networks = [
        networks[0]['cidr'] if networks else "192.168.1.0/24",  # First local network
        "8.8.8.0/24",      # Public Google DNS (should be blocked)
        "10.0.0.0/8",      # Large private network (should warn)
    ]

    for network in test_networks:
        can_scan, message = safety.safe_scan_check(network)
        status = "✅ ALLOWED" if can_scan else "🚫 BLOCKED"
        print(f"   {status}: {network:<15} - {message}")

    # Select network for actual scanning
    if not networks:
        print("❌ No networks available for scanning.")
        return

    selected_network = networks[0]['cidr']
    print(f"\n🎯 SELECTED NETWORK FOR SCANNING: {selected_network}")
    print(f"   Interface: {networks[0]['interface']}")
    print(f"   Your IP: {networks[0]['ip']}")

    # Get final confirmation
    print(f"\n⚠️  IMPORTANT SAFETY NOTES:")
    print(f"   • Only scan networks you own or have explicit permission to scan")
    print(f"   • Scanning without authorization may violate laws and policies")
    print(f"   • All scan activity is logged for audit purposes")
    print(f"   • This tool includes built-in safety mechanisms")

    confirm = input(f"\n🤔 Do you want to proceed with scanning {selected_network}? (yes/no): ").strip().lower()
    if confirm not in ['yes', 'y']:
        print("❌ Scan cancelled by user.")
        return

    # Perform discovery scan
    print(f"\n🔍 STEP 1: NETWORK DISCOVERY")
    print(f"   Scanning {selected_network} for live devices...")

    scan_start_time = time.time()
    devices = discovery.scan_subnet(selected_network)
    discovery_time = time.time() - scan_start_time

    if not devices:
        print("❌ No devices found. The network may be empty or scanning was blocked.")
        return

    print(f"\n📊 DISCOVERY RESULTS:")
    print(f"   Devices found: {len(devices)}")
    print(f"   Scan duration: {discovery_time:.2f} seconds")

    # Show basic device info
    print(f"\n📱 DEVICES DISCOVERED:")
    for ip, device in devices.items():
        print(f"   {ip:<15} | {device.hostname:<20} | {device.mac:<17} | {len(device.open_ports)} ports")

    # Perform device profiling
    print(f"\n🔬 STEP 2: DEVICE PROFILING")
    print(f"   Analyzing devices for detailed information...")

    profile_start_time = time.time()
    profiles = profiler.profile_devices_batch(devices)
    profiling_time = time.time() - profile_start_time

    print(f"\n📊 PROFILING RESULTS:")
    print(f"   Profiles created: {len(profiles)}")
    print(f"   Profiling duration: {profiling_time:.2f} seconds")

    # Show detailed profiles
    print(f"\n🔍 DETAILED DEVICE PROFILES:")
    for ip, profile in profiles.items():
        print(f"\n   📱 Device: {ip}")
        print(f"      Hostname: {profile.hostname}")
        print(f"      MAC: {profile.mac}")
        print(f"      Vendor: {profile.vendor}")
        print(f"      OS: {profile.os_guess} (confidence: {profile.os_accuracy}%)")
        print(f"      Device Type: {profile.os_family}")
        print(f"      Response Time: {profile.response_time_ms:.1f}ms")
        print(f"      Open Ports: {profile.open_ports}")

        if profile.services:
            print(f"      Services:")
            for port, service in profile.services.items():
                print(f"         {port:>5}: {service}")

        if profile.http_info:
            print(f"      HTTP Info: {profile.http_info}")

        if profile.vulnerabilities:
            print(f"      ⚠️  Vulnerabilities: {len(profile.vulnerabilities)}")
            for vuln in profile.vulnerabilities:
                print(f"         • {vuln['severity']}: {vuln['description']} (port {vuln['port']})")

        print(f"      🔒 Confidence Score: {profile.confidence_score:.1f}%")

    # Save results
    print(f"\n💾 SAVING RESULTS...")
    inventory_file = discovery.save_inventory()
    profiles_file = profiler.save_profiles(profiles)

    print(f"   Inventory saved: {inventory_file}")
    print(f"   Profiles saved: {profiles_file}")

    # Summary statistics
    print(f"\n📈 SCAN SUMMARY:")
    total_time = discovery_time + profiling_time
    print(f"   Total scan time: {total_time:.2f} seconds")
    print(f"   Devices discovered: {len(devices)}")
    print(f"   Devices profiled: {len(profiles)}")

    # Device type breakdown
    os_counts = {}
    vendor_counts = {}
    total_vulnerabilities = 0

    for profile in profiles.values():
        os_type = profile.os_family or "Unknown"
        os_counts[os_type] = os_counts.get(os_type, 0) + 1

        vendor = profile.vendor or "Unknown"
        vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1

        total_vulnerabilities += len(profile.vulnerabilities)

    print(f"\n   🖥️  OS Distribution:")
    for os_type, count in sorted(os_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"      {os_type:<15}: {count} devices")

    print(f"\n   🏭 Vendor Distribution:")
    for vendor, count in sorted(vendor_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
        print(f"      {vendor:<20}: {count} devices")

    if total_vulnerabilities > 0:
        print(f"\n   ⚠️  Security Issues:")
        print(f"      Total vulnerabilities found: {total_vulnerabilities}")
        print(f"      Devices with issues: {sum(1 for p in profiles.values() if p.vulnerabilities)}")

    print(f"\n✅ DEMO COMPLETED SUCCESSFULLY!")
    print(f"   Check the generated JSON files for detailed results.")
    print(f"   Review the scan_audit.log file for audit trail.")
    print(f"   Safety mechanisms prevented unauthorized scanning.")

if __name__ == "__main__":
    main()