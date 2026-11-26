# Forensics

## Memory Analysis

```bash
# Volatility 3
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.cmdline
vol -f memory.dmp windows.netscan
vol -f memory.dmp windows.hashdump
```

## PCAP Analysis

```bash
# Basic info
capinfos capture.pcap

# Filter HTTP
tshark -r capture.pcap -Y "http" -T fields -e http.request.uri

# Extract files
tshark -r capture.pcap --export-objects http,output/

# Follow TCP stream
tshark -r capture.pcap -q -z follow,tcp,ascii,0
```

## Disk / Stego

```bash
# File carving
binwalk -Me disk.img

# Steganography
zsteg image.png
steghide extract -sf image.jpg

# Hash verification
sha256sum suspicious_file
```