## What is a Win32 platform?
Is a programming interface that allows developers to create applications for Windows OS.

## What is a socket?
A network socket is a software endpoint that lets two programs send and receive data across a network or on the same computer.
An internet socket is defined by a combination of a transport protocol (such as TCP or UDP), an IP address, and a port number.

## What is WinPcap?
WinPcap is an open source library for packet capture and network analysis for the Win32 platforms.

Most networking applications access the network through widely used operatin system primitives such as sockets.

It allows us capture raw packets, filter packets

## Polling vs Event-driven libpcap programming

polling -> 

event-based -> pcap_loop() -> will be call by the OS when packet arrives


## Questions to answers

In the method pcap_open_live(argv[1], 65536)
(name of the device, portion of the packet to capture (65536 guarantees that the whole packet is captured))

What happend if the packets is less than that length?

Which kind of packets it refers? all?

What is pcap_t *adhandle? 

What is struct tm *tm ?


For each packet that we received, it always come the ethernet frame, that is the first bytes that we will see, see the image of ethernet-frame.png to understand the fields, and know how many bytes do you need to read, the preambule you don't read it, I don't know why, but it begins in destination address, source address, so the first 12 bytes are that addressess, and the following 2 bytes are the type, so it says to us which kind of protocol follow (IP, TCP, UDP, etc)

The packet capture library exports a set of primitives that allow the user software to receive the entire packet as it is received by the network interface card (i.e., full packet dump). This data is formatted as a plain buffer; you need to know the format of each protocol in order to parse the packet and check what is contained inside.

Please note that the information contained in the packet buffer is written in network byte order (which is big-endian), while Intel machines work the opposite way (little-endian). Therefore, all the fields that need to be read as numbers (e.g., TCP/UDP ports) need to be translated in the proper byte order before being able to operate on them (e.g., checking their value). In this case, it is strongly suggested to use the functions ntohX() (available in the C standard library) in order to convert numbers to the right format

Remember that your code always needs to check if the given offset in the packet is valid before loading data from the packet buffer. This can be done by checking that the actual offset is less than the packet length (or, better, the captured length)

int pcap_loop(pcap_t *p, int cnt, pcap_handler callback, u_char *user);


## Understanding some concepts

## 1. What is `pcap_t`?

`pcap_t` is an **opaque handle**, which means you're not supposed to look inside it. It's the "capture session" object that libpcap gives you, a bit like how `FILE *` works with `fopen()`:

```c
FILE   *f  = fopen("file.txt", "r");        // handle to a file
pcap_t *ad = pcap_open_live("eth0", ...);   // handle to a capture session
```

Inside libpcap (in `pcap-int.h`, which is not a public header) it holds things like:

- the OS socket or file descriptor it reads packets from
- the internal receive buffer
- the snaplen (`65536` in your code), the timeout and the promiscuous flag
- the **link-layer type** of the interface (Ethernet, Wi-Fi, loopback...)
- any BPF filter you set, error strings, and so on

You never read its fields directly. You just pass it to other functions:

- `pcap_loop(adhandle, ...)`
- `pcap_close(adhandle)`
- `pcap_datalink(adhandle)`
- `pcap_setfilter(adhandle, ...)`

---

## 2. Why do we always start with the Ethernet frame?

libpcap calls `packet_handler` **once per packet**, and `pkt_data` points to the start of *that one* packet. `header->caplen` tells you how many bytes in that buffer are valid, so you never read past it. You don't have to look for where one packet ends and the next one starts; libpcap already split them for you.

### Why Ethernet comes first: encapsulation

You can't read the first bytes and "guess" whether they're IP, TCP or UDP, because the protocols are **nested inside each other**. On an Ethernet interface, the first bytes are *always* the Ethernet header:

```
pkt_data
   |
   v
+--------------+-------------------+----------------+--------------+
| Ethernet hdr |     IP header     | TCP/UDP header |   payload    |
|   14 bytes   | 20-60 bytes (IHL) |  TCP: 20-60    | (e.g. HTTP)  |
|              |                   |  UDP: 8        |              |
+--------------+-------------------+----------------+--------------+
```

The IP header isn't at byte 0. It sits *inside* the Ethernet frame, and TCP/UDP sits *inside* the IP packet. So you have to parse from the outside in.

### Each layer tells you what the next one is

This is the key point. You don't guess anything. **Every header has a field that says what comes next:**

| Layer     | Field that names the next layer                                         | Field that gives the offset          |
|-----------|-------------------------------------------------------------------------|--------------------------------------|
| Ethernet  | `ether_type` (EtherType): `0x0800` = IPv4, `0x86DD` = IPv6, `0x0806` = ARP | fixed: 14 bytes                   |
| IP        | `ip_p` (protocol): `6` = TCP, `17` = UDP, `1` = ICMP                    | `ip_hl * 4` (IHL)                    |
| TCP / UDP | destination/source port: `80` = HTTP, `53` = DNS...                     | TCP: `th_off * 4`; UDP: 8 bytes      |

So the parsing in this lab goes like this:

```c
ethptr = (struct ether_header *) pkt_data;
if (ntohs(ethptr->ether_type) != ETHERTYPE_IP) return;  // not IPv4 (0x0800)

ip_offset = sizeof(struct ether_header);                // 14
ipptr = (struct ip *) (pkt_data + ip_offset);
if (ipptr->ip_p != IPPROTO_TCP) return;                 // not TCP (6)

l4_offset = ip_offset + ipptr->ip_hl * 4;               // skip the IP header
tcpptr = (struct tcphdr *) (pkt_data + l4_offset);
const u_char *payload = pkt_data + l4_offset + tcpptr->th_off * 4;   // HTTP starts here
// always check you stay below pkt_data + header->caplen
```

Your current code already does this down to the TCP/UDP ports, using nested `switch` statements instead of `return`. Finding the HTTP payload is the part left for step 2 of the lab.


### Two details to remember

- Use `ntohs()` / `ntohl()` on multi-byte fields, because network byte order is big-endian.
- `header->len` is the original length of the packet. Use `header->caplen` for bounds checks, because that's how many bytes you actually have.

## 3. Checking your understanding of the Ethernet frame

Looking at `ethernet-frame.png`:

```
| PREAMBLE | DEST ADDR | SRC ADDR | TYPE | DATA      | FCS |
|    8     |     6     |    6     |  2   | 46-1500   |  4  |
  ^^^^^^^^                                            ^^^^^
  removed by the network card (NIC) before libpcap sees the packet
```

So what you get in `pkt_data` starts at **Destination Address**:

```
pkt_data[0..5]    -> destination MAC  (6 bytes)
pkt_data[6..11]   -> source MAC       (6 bytes)
pkt_data[12..13]  -> type             (2 bytes, big-endian -> use ntohs)
pkt_data[14...]   -> data (the next protocol's header starts here)
```

That's exactly `struct ether_header` from `<net/ethernet.h>`: `ether_dhost[6]`, `ether_shost[6]`, `ether_type`. It's **14 bytes**.

```
Ethernet.type  --> says: IPv4 / IPv6 / ARP / VLAN ...
IP.protocol    --> says: TCP / UDP / ICMP ...
TCP/UDP.port   --> says (by convention): HTTP / DNS / ...
```

Common EtherType values:

| EtherType | Next protocol |
|-----------|---------------|
| `0x0800`  | IPv4          |
| `0x86DD`  | IPv6          |
| `0x0806`  | ARP           |
| `0x8100`  | VLAN tag (adds 4 more bytes before the real type) |

TCP and UDP are **never** EtherType values. You find them in the IP header's **Protocol** field (`6` = TCP, `17` = UDP, `1` = ICMP).

### Yes: `header->caplen` is your boundary

`caplen` is the number of bytes libpcap actually copied into `pkt_data`. Valid bytes are `pkt_data[0]` up to `pkt_data[caplen - 1]`. **Before you read any header, check that it fits:**

```c
if (header->caplen < 14) return;                  // not even a full Ethernet header
```

Then check again at every layer (see the `caplen` checks in `pcap_skeleton.c`).


## 4. Pointers and offsets inside `pkt_data`

### `ethptr` and `pkt_data` hold the same address

The cast doesn't copy or cut anything. The type only tells the compiler how to read the bytes that start at that address.

```
address:  1000  1001  ...  1005  1006  ...  1011  1012  1013  1014  ...
         +-----+-----+---+-----+-----+---+-----+-----+-----+-----+-----
bytes:   | 00  | 1a  |...| 5e  | ff  |...| aa  | 08  | 00  | 45  | ...
         +-----+-----+---+-----+-----+---+-----+-----+-----+-----+-----
         |<--- ether_dhost --->|<-ether_shost->|<-- type ->|<- IP header ...
            ^                                                 ^
            |                                                 |
pkt_data  = 1000  (const u_char *)                  ipptr   = 1014  (struct ip *)
ethptr    = 1000  (struct ether_header *)
```

### `ip_offset` and `l4_offset`

They are plain numbers: how many bytes to skip from `pkt_data` to reach each header. L4 means layer 4 (transport): TCP or UDP.

```
pkt_data
|
v
+------------+--------------+-------------+---------
|  Ethernet  |      IP      |  TCP / UDP  |  data
|  14 bytes  |  20 or more  |             |
+------------+--------------+-------------+---------
0            14             34 (if the IP header is 20 bytes)
             ^              ^
             |              |
             ip_offset      l4_offset = ip_offset + ip_hl * 4
```

- `ip_offset` is always 14 in this code (`sizeof(struct ether_header)`).
- `l4_offset` is calculated for each packet, because the IP header can carry options. Usually `ip_hl = 5`, so 5 * 4 = 20 bytes, and 14 + 20 = 34.


To run code:

```
gcc pcap_skeleton.c -lpcap -o pcap_skeleton
sudo ./pcap_skeleton eth0
```