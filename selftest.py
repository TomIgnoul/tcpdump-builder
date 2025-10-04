#!/usr/bin/env python3
"""
Self-test runner for tcpdump_builder.py

Tests the build_bpf pure function with various inputs and validates outputs.
"""

import sys
import os

# Import the build_bpf function from tcpdump_builder
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tcpdump_builder import build_bpf, validate_mac_address, validate_cidr, validate_port


def assert_equal(actual, expected, test_name):
    """Assert that actual equals expected, print result."""
    if actual == expected:
        print(f"✓ {test_name}")
        return True
    else:
        print(f"✗ {test_name}")
        print(f"  Expected: {expected}")
        print(f"  Actual:   {actual}")
        return False


def assert_raises(func, expected_exception, test_name, *args, **kwargs):
    """Assert that func raises expected_exception, print result."""
    try:
        func(*args, **kwargs)
        print(f"✗ {test_name}")
        print(f"  Expected {expected_exception.__name__} to be raised")
        return False
    except expected_exception:
        print(f"✓ {test_name}")
        return True
    except Exception as e:
        print(f"✗ {test_name}")
        print(f"  Expected {expected_exception.__name__}, got {type(e).__name__}: {e}")
        return False


def run_tests():
    """Run all unit tests."""
    print("=== Running build_bpf function tests ===\n")
    
    tests_passed = 0
    total_tests = 0
    
    # Test simple recipes (no parameters)
    tests = [
        (lambda: build_bpf('icmp'), "icmp", "ICMP filter"),
        (lambda: build_bpf('arp'), "arp", "ARP filter"),
        (lambda: build_bpf('dns'), "udp port 53 or tcp port 53", "DNS filter"),
        (lambda: build_bpf('dhcp'), "udp port 67 or udp port 68", "DHCP filter"),
        (lambda: build_bpf('http'), "tcp port 80", "HTTP filter"),
        (lambda: build_bpf('https'), "tcp port 443", "HTTPS filter"),
    ]
    
    for test_func, expected, name in tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test host filters
    host_tests = [
        (lambda: build_bpf('host', '192.168.1.1'), "host 192.168.1.1", "Host filter - any direction"),
        (lambda: build_bpf('host', '192.168.1.1', 'src'), "src host 192.168.1.1", "Host filter - source"),
        (lambda: build_bpf('host', '192.168.1.1', 'dst'), "dst host 192.168.1.1", "Host filter - destination"),
        (lambda: build_bpf('host', '192.168.1.1', 'any'), "host 192.168.1.1", "Host filter - any direction explicit"),
    ]
    
    for test_func, expected, name in host_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test net filters
    net_tests = [
        (lambda: build_bpf('net', '192.168.1.0/24'), "net 192.168.1.0/24", "Network filter - any direction"),
        (lambda: build_bpf('net', '10.0.0.0/8', 'src'), "src net 10.0.0.0/8", "Network filter - source"),
        (lambda: build_bpf('net', '172.16.0.0/12', 'dst'), "dst net 172.16.0.0/12", "Network filter - destination"),
    ]
    
    for test_func, expected, name in net_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test port filters
    port_tests = [
        (lambda: build_bpf('port', '80'), "port 80", "Port filter - any direction"),
        (lambda: build_bpf('port', '443', 'src'), "src port 443", "Port filter - source"),
        (lambda: build_bpf('port', '22', 'dst'), "dst port 22", "Port filter - destination"),
    ]
    
    for test_func, expected, name in port_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test MAC filters
    mac_tests = [
        (lambda: build_bpf('mac', 'aa:bb:cc:dd:ee:ff'), "ether host aa:bb:cc:dd:ee:ff", "MAC filter - valid format"),
        (lambda: build_bpf('mac', 'AA:BB:CC:DD:EE:FF'), "ether host AA:BB:CC:DD:EE:FF", "MAC filter - uppercase"),
        (lambda: build_bpf('mac', 'aa:bb:cc:dd:ee:ff'), "ether host aa:bb:cc:dd:ee:ff", "MAC filter - lowercase"),
    ]
    
    for test_func, expected, name in mac_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test VLAN filters
    vlan_tests = [
        (lambda: build_bpf('vlan'), "vlan", "VLAN filter - no ID"),
        (lambda: build_bpf('vlan', '100'), "vlan 100", "VLAN filter - with ID"),
        (lambda: build_bpf('vlan', ''), "vlan", "VLAN filter - empty ID"),
    ]
    
    for test_func, expected, name in vlan_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test custom filters
    custom_tests = [
        (lambda: build_bpf('custom', 'tcp and port 80'), "tcp and port 80", "Custom BPF filter"),
        (lambda: build_bpf('custom', 'ip and not icmp'), "ip and not icmp", "Custom BPF filter - complex"),
    ]
    
    for test_func, expected, name in custom_tests:
        total_tests += 1
        if assert_equal(test_func(), expected, name):
            tests_passed += 1
    
    # Test error cases
    error_tests = [
        (lambda: build_bpf('host'), ValueError, "Host filter - missing IP", 'host'),
        (lambda: build_bpf('net'), ValueError, "Network filter - missing CIDR", 'net'),
        (lambda: build_bpf('port'), ValueError, "Port filter - missing port", 'port'),
        (lambda: build_bpf('mac'), ValueError, "MAC filter - missing MAC", 'mac'),
        (lambda: build_bpf('custom'), ValueError, "Custom filter - missing BPF", 'custom'),
        (lambda: build_bpf('invalid'), ValueError, "Invalid choice", 'invalid'),
    ]
    
    for test_func, exception, name, *args in error_tests:
        total_tests += 1
        if assert_raises(test_func, exception, name):
            tests_passed += 1
    
    print(f"\n=== Validation function tests ===\n")
    
    # Test MAC address validation
    mac_validation_tests = [
        ("aa:bb:cc:dd:ee:ff", True, "Valid MAC - lowercase"),
        ("AA:BB:CC:DD:EE:FF", True, "Valid MAC - uppercase"),
        ("Aa:Bb:Cc:Dd:Ee:Ff", True, "Valid MAC - mixed case"),
        ("00:11:22:33:44:55", True, "Valid MAC - numbers"),
        ("aa:bb:cc:dd:ee", False, "Invalid MAC - too short"),
        ("aa:bb:cc:dd:ee:ff:gg", False, "Invalid MAC - too long"),
        ("aa:bb:cc:dd:ee:fg", False, "Invalid MAC - invalid hex"),
        ("aa-bb-cc-dd-ee-ff", False, "Invalid MAC - wrong separator"),
    ]
    
    for mac, expected, name in mac_validation_tests:
        total_tests += 1
        if assert_equal(validate_mac_address(mac), expected, name):
            tests_passed += 1
    
    # Test CIDR validation
    cidr_validation_tests = [
        ("192.168.1.0/24", True, "Valid CIDR"),
        ("10.0.0.0/8", True, "Valid CIDR - /8"),
        ("172.16.0.0/12", True, "Valid CIDR - /12"),
        ("192.168.1.1/32", True, "Valid CIDR - /32"),
        ("0.0.0.0/0", True, "Valid CIDR - /0"),
        ("192.168.1.0/33", False, "Invalid CIDR - prefix too large"),
        ("192.168.1.0/-1", False, "Invalid CIDR - negative prefix"),
        ("256.168.1.0/24", False, "Invalid CIDR - invalid IP"),
        ("192.168.1/24", False, "Invalid CIDR - incomplete IP"),
        ("192.168.1.0", False, "Invalid CIDR - no prefix"),
    ]
    
    for cidr, expected, name in cidr_validation_tests:
        total_tests += 1
        if assert_equal(validate_cidr(cidr), expected, name):
            tests_passed += 1
    
    # Test port validation
    port_validation_tests = [
        ("1", True, "Valid port - minimum"),
        ("65535", True, "Valid port - maximum"),
        ("80", True, "Valid port - common"),
        ("443", True, "Valid port - HTTPS"),
        ("0", False, "Invalid port - too low"),
        ("65536", False, "Invalid port - too high"),
        ("abc", False, "Invalid port - non-numeric"),
        ("", False, "Invalid port - empty"),
    ]
    
    for port, expected, name in port_validation_tests:
        total_tests += 1
        if assert_equal(validate_port(port), expected, name):
            tests_passed += 1
    
    # Summary
    print(f"\n=== Test Summary ===")
    print(f"Tests passed: {tests_passed}/{total_tests}")
    if tests_passed == total_tests:
        print("All tests passed! ✓")
        return True
    else:
        print(f"Failed tests: {total_tests - tests_passed}")
        return False


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
