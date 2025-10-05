#!/bin/bash
# This script safely copies the new DHCP config file to its final destination.

# Check if the source file exists
if [ ! -f "/home/ser02/final_project/dhcpd.conf.tmp" ]; then
    echo "Error: Source config file not found."
    exit 1
fi

# Copy the file
cp /home/ser02/final_project/dhcpd.conf.tmp /etc/dhcp/dhcpd.conf

# Check if the copy was successful
if [ $? -eq 0 ]; then
    echo "DHCP config updated successfully."
    # Clean up the temp file
    rm /home/ser02/final_project/dhcpd.conf.tmp
    exit 0
else
    echo "Error: Failed to copy DHCP config."
    exit 1
fi
