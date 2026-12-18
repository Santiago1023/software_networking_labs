# Questions about the HTTP-processing lab


## 4. "How do I know which fields are there and which are not?"

You don't have to guess this either. Every protocol has two kinds of headers.

### a) Fixed headers: always the same size and layout

- **Ethernet**: always 14 bytes, always the same 3 fields.
- **UDP**: always 8 bytes: src port, dst port, length, checksum.

For these you just cast a struct and read it.

### b) Variable headers: the header tells you its own size

Some headers have **optional fields** (the "Options" box in `ip.png`). The header always has a **length field** at the start that says how big the header really is, so you know where it ends.

**IPv4** (`ip.png`): the first 20 bytes are always there. Then there are 0 to 40 bytes of options.

```
byte 0 = | Version (4 bits) | IHL (4 bits) |
```

- `Version` = 4 for IPv4
- `IHL` = header length **in 32-bit words** (groups of 4 bytes) -> `ip_header_len = IHL * 4`
  - IHL = 5  -> 20 bytes (no options, the most common case)
  - IHL = 15 -> 60 bytes (maximum)

So you **never parse the options to skip them**. You just jump `IHL * 4` bytes and you're at the TCP/UDP header.

**TCP**: same idea. The first 20 bytes are always there, plus 0 to 40 bytes of options. Byte 12 holds the **Data Offset** (top 4 bits) = header length in 32-bit words -> `tcp_header_len = (pkt[12] >> 4) * 4`.

### Summary: for each layer, read only 2 things

You don't need *all* the fields. To walk through the packet, at each layer you only need:

1. **How long is this header?** (fixed value, or the length field)
2. **What comes next?** (type / protocol / port)

| Layer    | How long is it?            | What comes next?            |
|----------|----------------------------|-----------------------------|
| Ethernet | 14 (fixed)                 | `h_proto` (bytes 12-13)     |
| IPv4     | `(byte0 & 0x0F) * 4`       | `protocol` (byte 9)         |
| TCP      | `(byte12 >> 4) * 4`        | dst/src port (bytes 0-3)    |
| UDP      | 8 (fixed)                  | dst/src port (bytes 0-3)    |

The other fields (TTL, checksum, flags, ...) you read **only if the exercise asks for them**.

---

## 5. Yes: use a `switch`, one per layer

Your idea of a `switch` is the normal way to do it. You get a chain of "parse this layer, then switch on its 'next' field":

```c
#include <arpa/inet.h>   /* ntohs */

void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data)
{
    const u_char *end = pkt_data + header->caplen;   /* first byte we are NOT allowed to read */
    const u_char *p   = pkt_data;

    /* ---------- Layer 2: Ethernet ---------- */
    if (p + 14 > end) return;
    struct ethhdr *eth = (struct ethhdr *) p;
    p += 14;

    switch (ntohs(eth->h_proto)) {
    case 0x0800:                       /* IPv4 */
        break;                         /* continue below */
    case 0x86DD:
        printf("IPv6 packet\n");
        return;
    case 0x0806:
        printf("ARP packet\n");
        return;
    default:
        printf("Other EtherType 0x%04x\n", ntohs(eth->h_proto));
        return;
    }

    /* ---------- Layer 3: IPv4 ---------- */
    if (p + 20 > end) return;                    /* minimum IP header */
    int ip_hlen = (p[0] & 0x0F) * 4;             /* IHL * 4 */
    if (ip_hlen < 20 || p + ip_hlen > end) return;
    u_int8_t proto = p[9];                       /* Protocol field */
    p += ip_hlen;                                /* skip IP header + options */

    /* ---------- Layer 4 ---------- */
    switch (proto) {
    case 6: {                                    /* TCP */
        if (p + 20 > end) return;
        u_int16_t sport = ntohs(*(u_int16_t *)(p + 0));
        u_int16_t dport = ntohs(*(u_int16_t *)(p + 2));
        int tcp_hlen = (p[12] >> 4) * 4;
        if (tcp_hlen < 20 || p + tcp_hlen > end) return;
        p += tcp_hlen;

        int payload_len = end - p;               /* bytes of application data */
        printf("TCP %u -> %u, payload %d bytes\n", sport, dport, payload_len);

        /* ---------- Layer 7: HTTP ---------- */
        if ((dport == 80 || sport == 80) && payload_len > 0) {
            /* p now points to "GET / HTTP/1.1\r\n..." or "HTTP/1.1 200 OK..." */
        }
        break;
    }
    case 17: {                                   /* UDP */
        if (p + 8 > end) return;
        u_int16_t sport = ntohs(*(u_int16_t *)(p + 0));
        u_int16_t dport = ntohs(*(u_int16_t *)(p + 2));
        printf("UDP %u -> %u\n", sport, dport);
        break;
    }
    case 1:
        printf("ICMP\n");
        break;
    default:
        printf("Other IP protocol %u\n", proto);
    }
}
```

Things to notice:

- `end = pkt_data + caplen` is computed **once**. Before reading each header we check `p + size > end`. That's how you stay inside the boundaries from `buffer-boundaries.png`.
- `p` moves forward layer by layer: `+14`, then `+ip_hlen`, then `+tcp_hlen`. After the last step, `p` points to the HTTP text.
- Each `switch` only looks at **one** field: the "what comes next" field of the current layer.
- Port 80 = HTTP is only a **convention**. The port tells you what the application *probably* is. To be sure, you check the payload (does it start with `GET `, `POST `, `HTTP/`...?).
