#include <stdio.h>            /* Standard C include file for I/O functions */
#include <time.h>             /* Include file for time manipulation functions */
#include <net/ethernet.h>     /* Definition of the 'ether_header' structure */
#include <pcap.h>             /* Include files for libpcap functions */
#include <netinet/ip.h>       /* Definition of the 'ip' structure (IPv4 header) */
#include <netinet/tcp.h>      /* Definition of the 'tcphdr' structure */
#include <netinet/udp.h>      /* Definition of the 'udphdr' structure */
#include <arpa/inet.h>        /* ntohs(), inet_ntop() */

/* Prototype of the packet handler */
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data);

/*
struct pcap_pkthdr {
    struct timeval ts; // timestamp
    bfp_u_int32 caplen; // captured packet length
    bfp_u_int32 len;    // total packet length
}
struct timeval {
    long tv_sec;    // seconds
    long tv_usec;    // microseconds
}
struct ether_header {
    u_int8_t ether_dhost[6];    // 6 bytes destination address
    u_int8_t ether_shost[6];    // 6 bytes source address
    u_int16_t ether_type;   // 2 bytes ethertype

}
struct ip {                 // 20 bytes without options
    unsigned int ip_hl:4;   // header length, in 4-byte words (4 bits)
    unsigned int ip_v:4;    // version (4 bits)
    u_int8_t ip_tos;        // type of service
    u_int16_t ip_len;       // total length
    u_int16_t ip_id;        // identification
    u_int16_t ip_off;       // fragment offset field
    u_int8_t ip_ttl;        // time to live
    u_int8_t ip_p;          // protocol: 6 = TCP, 17 = UDP, 1 = ICMP
    u_int16_t ip_sum;       // checksum
    struct in_addr ip_src;  // source address (4 bytes)
    struct in_addr ip_dst;  // destination address (4 bytes)
};
struct tcphdr {             // 20 bytes without options
    u_int16_t th_sport;     // source port
    u_int16_t th_dport;     // destination port
    u_int32_t th_seq;       // sequence number
    u_int32_t th_ack;       // acknowledgement number
    u_int8_t th_x2:4;       // unused (4 bits)
    u_int8_t th_off:4;      // data offset = TCP header length, in 4-byte words (4 bits)
    u_int8_t th_flags;      // SYN, ACK, FIN, RST, PUSH, URG
    u_int16_t th_win;       // window
    u_int16_t th_sum;       // checksum
    u_int16_t th_urp;       // urgent pointer
};
struct udphdr {             // always 8 bytes
    u_int16_t uh_sport;     // source port
    u_int16_t uh_dport;     // destination port
    u_int16_t uh_ulen;      // length of UDP header + data
    u_int16_t uh_sum;       // checksum
};
*/
int main(int argc, char **argv)
{
    pcap_t *adhandle;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (argc != 2)
    {	
        printf("Usage: %s network_device_name (e.g., eth0)\n\n", argv[0]);
        return -1;
    }

    /* Open the capture device */
    if ( (adhandle= pcap_open_live(argv[1],  // name of the device
                              65536,         // portion of the packet to capture
                                             // Warning: with GRO, IP packets can be even larger
                              1,             // promiscuous mode
                              1000,          // read timeout, 1 second
                              errbuf         // error buffer
                              ) ) == NULL)
    {
        fprintf(stderr,"Unable to open the adapter: either %s is not supported by libpcap, ", argv[1]);
        fprintf(stderr, "or you do not have 'superuser' privileges\n\n");
        return -1;
    }

    printf("\nlistening on %s...\n", argv[1]);

    /* start the capture */
    pcap_loop(adhandle, 0, packet_handler, NULL);

    pcap_close(adhandle);
    return 0;
}


/* 
Callback function invoked by libpcap for each incoming packet
*header is metadata of the packet
*pkt_data is the packet data
*/
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data)
{
    struct tm *tm;
    char timestr[32];
    time_t local_tv_sec;
    struct ether_header *ethptr;
    struct ip *ipptr;                   /* IPv4 header */
    struct tcphdr *tcpptr;              /* TCP header */
    struct udphdr *udpptr;              /* UDP header */
    unsigned int ip_offset;             /* where the IP header starts in the packet */
    unsigned int l4_offset;             /* where the TCP/UDP header starts in the packet */
    unsigned int payload_offset;        /* where the TCP data (HTTP) starts in the packet */
    int payload_len;                    /* bytes of TCP data, signed because a malformed packet could give < 0 */
    char ip_src[INET_ADDRSTRLEN];       /* IP addresses as text, e.g. "192.168.1.10" */
    char ip_dst[INET_ADDRSTRLEN];

    // we know that the first 14 bytes will give me the addressess, and the type of the following data
    /* Cast the packet buffer into a pointer to an Ethernet frame */
    ethptr = (struct ether_header *) pkt_data;

    /* Convert the timestamp to a readable format */
    local_tv_sec = header->ts.tv_sec;
    tm= localtime(&local_tv_sec);
    strftime(timestr, sizeof timestr, "%Y-%m-%d %H:%M:%S", tm);
    /*
    professor example
    %s. -> timestr -> "2026-12-11 15:42:07" (. -> separate seconds of microseconds)
    %.6ld -> header-> ts.tv_usec -> the microseconds always with 6 digits
    %d -> header->len (real length of the packet in bytes)
    printf("%s.%.6ld (len %d) - ", timestr, header->ts.tv_usec, header->len);
    */

    printf("%s.%.6ld %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x  ",
        timestr,
        header->ts.tv_usec,
        ethptr->ether_shost[0], ethptr->ether_shost[1], ethptr->ether_shost[2], ethptr->ether_shost[3], ethptr->ether_shost[4], ethptr->ether_shost[5],
        ethptr->ether_dhost[0], ethptr->ether_dhost[1], ethptr->ether_dhost[2], ethptr->ether_dhost[3], ethptr->ether_dhost[4], ethptr->ether_dhost[5]);

    /* Level 1: the EtherType says what comes after the Ethernet header */
    switch (ntohs(ethptr->ether_type))
    {
        // case 0x800: printf("IP\n"); break;
        // case 0x806: printf("ARP\n"); break;
        // case 0x86dd: printf("IP6\n"); break;
        // default: printf("Unknown\n"); break;
        case ETHERTYPE_IP:      /* 0x0800 - IPv4 */
            /* the IP header starts right after the 14 bytes of the Ethernet header */
            ip_offset = sizeof(struct ether_header);

            /* never read beyond the captured bytes (README section 2.6)
            caplen -> bytes captured by libpcap and we have in pkt_data
            sizeof(struct ip) at least 20 bytes            
            */
            if (header->caplen < ip_offset + sizeof(struct ip))
            {
                printf("IP (truncated)\n");
                break;
            }
            /* ipptr is a pointer to a struct ip. pkt_data points to the first byte of the packet (offset 0),
            so pkt_data + ip_offset points to byte 14, where the IP header starts.
            The cast only changes how those bytes are read, nothing is copied */
            ipptr = (struct ip *) (pkt_data + ip_offset);

            /* inet_ntop = network to presentation: converts the 4 bytes of an IP into text
            AF_INET        -> IPv4 address
            &ipptr->ip_src -> where it reads: the 4 bytes inside the packet
            ip_src         -> where it writes: my char array, e.g. "172.20.234.128"
            sizeof ip_src  -> size of my array (16), so it never writes beyond it
            ntohl() is not needed, inet_ntop expects network byte order
            */
            inet_ntop(AF_INET, &ipptr->ip_src, ip_src, sizeof ip_src);
            inet_ntop(AF_INET, &ipptr->ip_dst, ip_dst, sizeof ip_dst);

            /* no \n here: the protocol and the ports are printed later on the same line */
            printf("%s -> %s  ", ip_src, ip_dst);

            /* the IP header length is in 4-byte words, and it can be > 20 bytes (options) */
            l4_offset = ip_offset + ipptr->ip_hl * 4;

            /* Level 2: the IP protocol field says what comes after the IP header */
            switch (ipptr->ip_p)
            {
                case IPPROTO_TCP:   /* 6 */
                    if (header->caplen < l4_offset + sizeof(struct tcphdr))
                    {
                        printf("TCP (truncated)\n");
                        break;
                    }
                    tcpptr = (struct tcphdr *) (pkt_data + l4_offset);
                    /* no \n here: the HTTP information goes on the same line */
                    printf("TCP  %u -> %u", ntohs(tcpptr->th_sport), ntohs(tcpptr->th_dport));

                    /* the TCP header length is in 4-byte words, like ip_hl */
                    payload_offset = l4_offset + tcpptr->th_off * 4;

                    /* ip_len = IP header + TCP header + data, so data = ip_len - both headers.
                    caplen is not used here because Ethernet can add padding after the IP packet */
                    payload_len = ntohs(ipptr->ip_len) - ipptr->ip_hl * 4 - tcpptr->th_off * 4;

                    /* HTTP requests go to the TCP destination port 80 */
                    if (ntohs(tcpptr->th_dport) == 80)
                        printf("  payload_offset %u, payload_len %d", payload_offset, payload_len);

                    printf("\n");
                    break;

                case IPPROTO_UDP:   /* 17 */
                    if (header->caplen < l4_offset + sizeof(struct udphdr))
                    {
                        printf("UDP (truncated)\n");
                        break;
                    }
                    udpptr = (struct udphdr *) (pkt_data + l4_offset);
                    printf("UDP  %u -> %u\n", ntohs(udpptr->uh_sport), ntohs(udpptr->uh_dport));
                    break;

                case IPPROTO_ICMP:  /* 1 - no ports */
                    printf("ICMP\n");
                    break;

                default:            /* other protocol carried by IP - no ports */
                    printf("IP proto %u\n", ipptr->ip_p);
                    break;
            }
            break;

        /* not IPv4: no IP addresses and no ports, the fields stay blank */
        case ETHERTYPE_ARP:     /* 0x0806 */
            printf("ARP\n");
            break;
        case ETHERTYPE_IPV6:    /* 0x86DD */
            printf("IPv6\n");
            break;
        default:
            printf("Unknown (0x%04x)\n", ntohs(ethptr->ether_type));
            break;
    }

    /* with profesor code, it prints (2026-12-11 16:57:33.407035 (len 90) - IP)*/
}