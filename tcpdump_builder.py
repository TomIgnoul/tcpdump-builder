#!/usr/bin/env python3
"""
tcpdump Command Builder - MVP

A CLI tool that asks questions and prints a ready-to-run tcpdump command.
Never captures packets itself; only generates the command.
"""

import sys
import json
import os
import re


def get_interface():
    """Get network interface from user with validation."""
    while True:
        interface = input("Interface (e.g., eth0, wlan0): ").strip()
        if interface:
            return interface
        print("Error: Interface cannot be blank. Please enter a valid interface.")


def get_boolean_prompt(prompt, default=False):
    """Get yes/no response from user with default."""
    default_str = " [Y/n]" if default else " [y/N]"
    while True:
        response = input(f"{prompt}{default_str}: ").strip().lower()
        if not response:
            return default
        if response in ['y', 'yes']:
            return True
        if response in ['n', 'no']:
            return False
        print("Error: Please enter 'y' for yes or 'n' for no.")


def get_number_input(prompt, default=0, min_val=0):
    """Get numeric input from user with validation."""
    while True:
        try:
            value = input(f"{prompt} (default {default}): ").strip()
            if not value:
                return default
            num = int(value)
            if num >= min_val:
                return num
            print(f"Error: Value must be >= {min_val}")
        except ValueError:
            print("Error: Please enter a valid number.")


def get_optional_string(prompt):
    """Get optional string input from user."""
    return input(f"{prompt} (optional): ").strip()


def validate_mac_address(mac):
    """Validate MAC address format using regex."""
    pattern = r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
    return bool(re.match(pattern, mac))


def validate_cidr(cidr):
    """Validate CIDR notation using regex."""
    pattern = r'^\d+\.\d+\.\d+\.\d+/\d{1,2}$'
    if not re.match(pattern, cidr):
        return False
    
    # Additional validation for IP and prefix length
    try:
        ip_part, prefix_part = cidr.split('/')
        prefix_len = int(prefix_part)
        if not (0 <= prefix_len <= 32):
            return False
        
        # Validate IP octets
        octets = ip_part.split('.')
        if len(octets) != 4:
            return False
        for octet in octets:
            if not (0 <= int(octet) <= 255):
                return False
        return True
    except (ValueError, AttributeError):
        return False


def validate_port(port):
    """Validate port number (1-65535)."""
    try:
        port_num = int(port)
        return 1 <= port_num <= 65535
    except (ValueError, TypeError):
        return False


def build_bpf(choice, value=None, direction=None):
    """
    Pure function to build BPF filter expressions.
    
    Args:
        choice: Recipe choice string (host, net, port, icmp, arp, dns, dhcp, http, https, mac, vlan, custom)
        value: Optional value for parameterized filters (IP, network, port, MAC, VLAN ID, custom BPF)
        direction: Optional direction (any, src, dst) for host/net/port filters
    
    Returns:
        BPF filter expression string
    """
    if choice == 'host':
        if not value:
            raise ValueError("Host IP address is required")
        if direction == 'any' or not direction:
            return f"host {value}"
        else:
            return f"{direction} host {value}"
    
    elif choice == 'net':
        if not value:
            raise ValueError("Network CIDR is required")
        if not validate_cidr(value):
            raise ValueError("Invalid CIDR notation")
        if direction == 'any' or not direction:
            return f"net {value}"
        else:
            return f"{direction} net {value}"
    
    elif choice == 'port':
        if not value:
            raise ValueError("Port number is required")
        if not validate_port(value):
            raise ValueError("Port must be between 1 and 65535")
        if direction == 'any' or not direction:
            return f"port {value}"
        else:
            return f"{direction} port {value}"
    
    elif choice == 'icmp':
        return "icmp"
    elif choice == 'arp':
        return "arp"
    elif choice == 'dns':
        return "udp port 53 or tcp port 53"
    elif choice == 'dhcp':
        return "udp port 67 or udp port 68"
    elif choice == 'http':
        return "tcp port 80"
    elif choice == 'https':
        return "tcp port 443"
    elif choice == 'mac':
        if not value:
            raise ValueError("MAC address is required")
        if not validate_mac_address(value):
            raise ValueError("Invalid MAC address format")
        return f"ether host {value}"
    elif choice == 'vlan':
        if value:
            return f"vlan {value}"
        else:
            return "vlan"
    elif choice == 'custom':
        if not value:
            raise ValueError("Custom BPF expression is required")
        return value
    else:
        raise ValueError(f"Unknown recipe choice: {choice}")


def load_custom_recipes():
    """Load custom recipes from recipes.json file if it exists."""
    recipes_file = "recipes.json"
    custom_recipes = []
    
    if os.path.exists(recipes_file):
        try:
            with open(recipes_file, 'r') as f:
                data = json.load(f)
                
            # Validate and extract recipes
            if isinstance(data, list):
                for recipe in data:
                    if isinstance(recipe, dict) and 'name' in recipe and 'bpf' in recipe:
                        custom_recipes.append(recipe)
                    else:
                        print(f"Warning: Invalid recipe format in {recipes_file}, skipping")
            else:
                print(f"Warning: {recipes_file} should contain a list of recipes")
                
        except json.JSONDecodeError as e:
            print(f"Warning: Invalid JSON in {recipes_file}: {e}")
        except Exception as e:
            print(f"Warning: Error reading {recipes_file}: {e}")
    
    return custom_recipes


def show_recipe_menu(custom_recipes):
    """Display the BPF filter recipe menu with custom recipes if available."""
    print("\nBPF Filter Recipes:")
    
    menu_num = 1
    
    # Show custom recipes first if available
    if custom_recipes:
        print("--- Custom Recipes ---")
        for recipe in custom_recipes:
            print(f"{menu_num}. {recipe['name']} - Custom recipe")
            menu_num += 1
        print("--- Built-in Recipes ---")
    
    # Built-in recipes
    built_in_recipes = [
        "host - Filter by IP address",
        "net - Filter by network/subnet", 
        "port - Filter by port number",
        "icmp - ICMP packets",
        "arp - ARP packets",
        "dns - DNS traffic (port 53)",
        "dhcp - DHCP traffic (ports 67/68)",
        "http - HTTP traffic (port 80)",
        "https - HTTPS traffic (port 443)",
        "mac - Filter by MAC address",
        "vlan - VLAN traffic",
        "custom - Enter raw BPF expression"
    ]
    
    for recipe_desc in built_in_recipes:
        print(f"{menu_num}. {recipe_desc}")
        menu_num += 1
    
    return menu_num - 1  # Return total number of menu items


def get_direction():
    """Get traffic direction for host/net/port filters."""
    print("Direction:")
    print("1. any - Both source and destination")
    print("2. src - Source only")
    print("3. dst - Destination only")
    
    while True:
        choice = input("Direction [1-3]: ").strip()
        if choice == '1':
            return 'any'
        elif choice == '2':
            return 'src'
        elif choice == '3':
            return 'dst'
        print("Error: Please enter 1, 2, or 3.")


def build_bpf_filter(custom_recipes):
    """Build BPF filter expression based on user's recipe choice."""
    max_choice = show_recipe_menu(custom_recipes)
    
    while True:
        choice = input(f"\nSelect recipe [1-{max_choice}]: ").strip()
        
        try:
            choice_num = int(choice)
        except ValueError:
            print(f"Error: Please enter a number between 1 and {max_choice}.")
            continue
            
        # Handle custom recipes (if any)
        if custom_recipes and 1 <= choice_num <= len(custom_recipes):
            return custom_recipes[choice_num - 1]['bpf']
        
        # Adjust choice number for built-in recipes
        built_in_start = len(custom_recipes) + 1 if custom_recipes else 1
        built_in_choice = choice_num - len(custom_recipes) if custom_recipes else choice_num
        
        try:
            if built_in_choice == 1:  # host
                direction = get_direction()
                host = input("Enter IP address: ").strip()
                return build_bpf('host', host, direction)
                
            elif built_in_choice == 2:  # net
                direction = get_direction()
                net = input("Enter network (e.g., 192.168.1.0/24): ").strip()
                return build_bpf('net', net, direction)
                
            elif built_in_choice == 3:  # port
                direction = get_direction()
                port = input("Enter port number: ").strip()
                return build_bpf('port', port, direction)
                
            elif built_in_choice == 4:  # icmp
                return build_bpf('icmp')
            elif built_in_choice == 5:  # arp
                return build_bpf('arp')
            elif built_in_choice == 6:  # dns
                return build_bpf('dns')
            elif built_in_choice == 7:  # dhcp
                return build_bpf('dhcp')
            elif built_in_choice == 8:  # http
                return build_bpf('http')
            elif built_in_choice == 9:  # https
                return build_bpf('https')
            elif built_in_choice == 10:  # mac
                mac = input("Enter MAC address (e.g., aa:bb:cc:dd:ee:ff): ").strip()
                return build_bpf('mac', mac)
            elif built_in_choice == 11:  # vlan
                vlan_id = input("Enter VLAN ID (optional): ").strip()
                return build_bpf('vlan', vlan_id)
            elif built_in_choice == 12:  # custom
                custom = input("Enter raw BPF expression: ").strip()
                return build_bpf('custom', custom)
        except ValueError as e:
            print(f"Error: {e}")
            continue
        else:
            print(f"Error: Please enter a number between 1 and {max_choice}.")


def build_tcpdump_command(interface, disable_resolution, verbosity, snaplen, packet_count, pcap_file, bpf_filter):
    """Build the final tcpdump command string."""
    cmd_parts = ["sudo tcpdump"]
    
    # Interface
    cmd_parts.append(f"-i {interface}")
    
    # Name resolution
    if disable_resolution:
        cmd_parts.append("-nn")
    
    # Verbosity (suppress if writing to file)
    if verbosity and not pcap_file:
        cmd_parts.append("-vvv")
    elif verbosity and pcap_file:
        print("Note: Verbose output (-vvv) suppressed when writing to file (-w)")
    
    # Snaplen
    if snaplen > 0:
        cmd_parts.append(f"-s {snaplen}")
    
    # Packet count
    if packet_count > 0:
        cmd_parts.append(f"-c {packet_count}")
    
    # Output file
    if pcap_file:
        cmd_parts.append(f"-w {pcap_file}")
    
    # BPF filter
    if bpf_filter:
        cmd_parts.append(f"({bpf_filter})")
    
    return " ".join(cmd_parts)


def main():
    """Main function to orchestrate the tcpdump command builder."""
    print("=== tcpdump Command Builder ===")
    print("This tool generates tcpdump commands. It does NOT capture packets.")
    
    # Get basic parameters
    print("\n--- Basic Parameters ---")
    interface = get_interface()
    disable_resolution = get_boolean_prompt("Disable name resolution", True)
    verbosity = get_boolean_prompt("Enable verbose output", False)
    snaplen = get_number_input("Snaplen (0 = full packet)", 0, 0)
    packet_count = get_number_input("Packet count (0 = unlimited)", 0, 0)
    pcap_file = get_optional_string("Output pcap file")
    
    # Get BPF filter
    print("\n--- BPF Filter ---")
    custom_recipes = load_custom_recipes()
    bpf_filter = build_bpf_filter(custom_recipes)
    
    # Build and display commands
    command = build_tcpdump_command(
        interface, disable_resolution, verbosity, 
        snaplen, packet_count, pcap_file, bpf_filter
    )
    
    # Create safer first run command with -c 10
    safer_parts = ["sudo tcpdump"]
    safer_parts.append(f"-i {interface}")
    if disable_resolution:
        safer_parts.append("-nn")
    if verbosity and not pcap_file:
        safer_parts.append("-vvv")
    if snaplen > 0:
        safer_parts.append(f"-s {snaplen}")
    safer_parts.append("-c 10")  # Always add -c 10 for safer run
    if pcap_file:
        safer_parts.append(f"-w {pcap_file}")
    if bpf_filter:
        safer_parts.append(f"({bpf_filter})")
    
    safer_command = " ".join(safer_parts)
    
    print(f"\n=== Copy & run: ===")
    print(command)
    print(f"\n=== Safer first run: ===")
    print(safer_command)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\nError: {e}")
        sys.exit(1)
