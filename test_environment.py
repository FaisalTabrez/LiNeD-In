"""
Environment Test Script
Verifies that all required libraries are installed and shows available networks
"""

import sys
import platform
import subprocess

def check_python_version():
    """Check Python version compatibility"""
    version = sys.version_info
    print(f"Python version: {version.major}.{version.minor}.{version.micro}")
    if version.major >= 3 and version.minor >= 7:
        print("✓ Python version is compatible")
        return True
    else:
        print("✗ Python 3.7+ is required")
        return False

def check_admin_privileges():
    """Check if running with administrator privileges"""
    try:
        if platform.system() == "Windows":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except:
        return False

def install_requirements():
    """Install required Python packages"""
    print("\n=== Installing Required Packages ===")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✓ All packages installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"✗ Error installing packages: {e}")
        return False

def test_imports():
    """Test if all required modules can be imported"""
    print("\n=== Testing Module Imports ===")
    modules = [
        ("json", "Built-in JSON module"),
        ("socket", "Built-in socket module"),
        ("threading", "Built-in threading module"),
        ("datetime", "Built-in datetime module"),
        ("ipaddress", "Built-in ipaddress module"),
        ("netifaces", "Network interface discovery"),
        ("nmap", "Nmap port scanning"),
        ("scapy", "Packet manipulation"),
        ("psutil", "System utilities")
    ]

    failed_imports = []
    for module_name, description in modules:
        try:
            __import__(module_name)
            print(f"✓ {module_name} - {description}")
        except ImportError as e:
            print(f"✗ {module_name} - {description} (Error: {e})")
            failed_imports.append(module_name)

    return len(failed_imports) == 0

def show_network_interfaces():
    """Show available network interfaces"""
    print("\n=== Network Interface Discovery ===")
    try:
        import netifaces
        interfaces = netifaces.interfaces()

        if not interfaces:
            print("No network interfaces found")
            return

        for i, interface in enumerate(interfaces):
            print(f"\nInterface {i+1}: {interface}")
            addrs = netifaces.ifaddresses(interface)

            # IPv4 addresses
            if netifaces.AF_INET in addrs:
                for addr_info in addrs[netifaces.AF_INET]:
                    ip = addr_info.get('addr')
                    netmask = addr_info.get('netmask')
                    if ip and not ip.startswith('127.'):
                        print(f"  IPv4: {ip}/{netmask}")

            # IPv6 addresses
            if netifaces.AF_INET6 in addrs:
                for addr_info in addrs[netifaces.AF_INET6]:
                    ipv6 = addr_info.get('addr')
                    if ipv6:
                        print(f"  IPv6: {ipv6}")

    except ImportError:
        print("netifaces module not available - cannot detect network interfaces")
    except Exception as e:
        print(f"Error detecting network interfaces: {e}")

def test_nmap():
    """Test if nmap is available and working"""
    print("\n=== Nmap Availability Test ===")
    try:
        import nmap
        nm = nmap.PortScanner()
        print("✓ python-nmap module imported successfully")

        # Try to get nmap version
        try:
            result = subprocess.run(['nmap', '--version'], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                print("✓ Nmap is installed and accessible")
                # Extract version info
                first_line = result.stdout.split('\n')[0]
                print(f"  {first_line}")
            else:
                print("✗ Nmap not found - install from https://nmap.org/")
        except FileNotFoundError:
            print("✗ Nmap executable not found")
            print("  Please install Nmap from https://nmap.org/")
        except subprocess.TimeoutExpired:
            print("✗ Nmap command timed out")
    except ImportError:
        print("✗ python-nmap module not available")

def main():
    """Main test function"""
    print("=== Live Network Device Inventory - Environment Test ===")
    print(f"Platform: {platform.system()} {platform.release()}")
    print(f"Architecture: {platform.machine()}")

    # Check Python version
    if not check_python_version():
        return

    # Check admin privileges
    print(f"\n=== Administrator Privileges ===")
    if check_admin_privileges():
        print("✓ Running with administrator privileges")
    else:
        print("⚠ Not running with administrator privileges")
        print("  Some scanning features may be limited")

    # Install requirements
    if not install_requirements():
        print("\n⚠ Some packages failed to install. You may need to install them manually.")
        print("  Run: pip install -r requirements.txt")

    # Test imports
    if not test_imports():
        print("\n⚠ Some required modules are missing. Network scanning may not work properly.")

    # Show network interfaces
    show_network_interfaces()

    # Test nmap
    test_nmap()

    print("\n=== Test Complete ===")
    print("If all checks passed, you're ready to start network scanning!")
    print("You can now run: python discovery.py")

if __name__ == "__main__":
    main()