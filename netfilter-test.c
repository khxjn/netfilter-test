#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <linux/netfilter.h>		/* for NF_ACCEPT */
#include <errno.h>
#include <string.h>

#include <libnetfilter_queue/libnetfilter_queue.h>
#include "struct_hdr.h"

void usage(){
	printf("syntax : netfilter-test <host>\n");
	printf("sample : netfilter-test test.gilgil.net\n");
}

char *host;

void dump(unsigned char* buf, int size) {
	int i;
	for (i = 0; i < size; i++) {
		if (i != 0 && i % 16 == 0)
			printf("\n");
		printf("%02X ", buf[i]);
	}
	printf("\n");
}

/* returns packet id */
static u_int32_t print_pkt (struct nfq_data *tb)
{
	int id = 0;
	struct nfqnl_msg_packet_hdr *ph;
	struct nfqnl_msg_packet_hw *hwph;
	u_int32_t mark,ifi;
	int ret;
	unsigned char *data;

	ph = nfq_get_msg_packet_hdr(tb);
	if (ph) {
		id = ntohl(ph->packet_id);
		printf("hw_protocol=0x%04x hook=%u id=%u ",
			ntohs(ph->hw_protocol), ph->hook, id);
	}

	hwph = nfq_get_packet_hw(tb);
	if (hwph) {
		int i, hlen = ntohs(hwph->hw_addrlen);

		printf("hw_src_addr=");
		for (i = 0; i < hlen-1; i++)
			printf("%02x:", hwph->hw_addr[i]);
		printf("%02x ", hwph->hw_addr[hlen-1]);
	}

	mark = nfq_get_nfmark(tb);
	if (mark)
		printf("mark=%u ", mark);

	ifi = nfq_get_indev(tb);
	if (ifi)
		printf("indev=%u ", ifi);

	ifi = nfq_get_outdev(tb);
	if (ifi)
		printf("outdev=%u ", ifi);
	ifi = nfq_get_physindev(tb);
	if (ifi)
		printf("physindev=%u ", ifi);

	ifi = nfq_get_physoutdev(tb);
	if (ifi)
		printf("physoutdev=%u ", ifi);

	ret = nfq_get_payload(tb, &data);
	if (ret >= 0) {
		//dump(data, ret);
		printf("payload_len=%d\n", ret);
	}
	fputc('\n', stdout);

	return id;
}

// ipv4 확인하고
// ihl 확인해 tcp 시작 위치 찾고
// dst 80 확인한 뒤
// HTTP request에서 HOST 필드 추출해서
// 같다면 nfq_set_verdict 함수의 3번째 인자를 NF_ACCEPT에서 NF_DROP으로 변경
static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
	      struct nfq_data *nfa, void *data)
{
	u_int32_t id = print_pkt(nfa); // 패킷의 id 반환

	unsigned char *packet;
	int ret = nfq_get_payload(nfa, &packet);

	if (ret < sizeof(Ipv4_hdr)) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
    }
	Ipv4_hdr *ip_hdr = (Ipv4_hdr *)packet;

	if((ip_hdr->ip_hl)>>4 == IPVERSION && ip_hdr->protocol == IPPROTO_TCP){
		uint8_t ihl = ip_hdr->ip_hl & 0x0F;
		uint32_t ip_hdr_len = ihl*4;
		if (ret < ip_hdr_len + sizeof(Tcp_hdr)) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
        }
		Tcp_hdr *tcp_hdr = (Tcp_hdr *)(packet + ip_hdr_len);

		if(ntohs(tcp_hdr->tcp_dst) == 80) {
			uint8_t thl = tcp_hdr->tcp_hl >> 4;
			uint32_t tcp_hdr_len = thl*4;
			if (ret < ip_hdr_len + tcp_hdr_len) {
    			return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
			}

			unsigned char *packet_http = packet + ip_hdr_len + tcp_hdr_len;
			int http_len = ret - ip_hdr_len - tcp_hdr_len;
			if (http_len > 0) {
                char *http_data = (char *)packet_http;

				if (strncmp(http_data, "GET ", 4) == 0 || strncmp(http_data, "POST ", 5) == 0 || strncmp(http_data, "HEAD ", 5) == 0 || strncmp(http_data, "PUT ", 4) == 0){
					for (int i = 0; i <= http_len - 5; i++) {
						if (strncmp(http_data + i, "Host:", 5) == 0 && (i + 6 + strlen(host) + 2 <= http_len)) {
							char *host_start = http_data + i + 6;
							if (strncmp(host_start, host, strlen(host)) == 0) {
								if (*(host_start + strlen(host)) == '\r' || *(host_start + strlen(host)) == ':') {
									printf("drop %s\n", host);
									return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
								}
							}
							break; 
						}
					}
				}
			}
		}
	}
	printf("entering callback\n");
	return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
}

int main(int argc, char **argv)
{
	if (argc != 2) {
        usage();
        exit(1);
    }
	host = argv[1];

	struct nfq_handle *h;
	struct nfq_q_handle *qh;
	struct nfnl_handle *nh;
	int fd;
	int rv;
	char buf[4096] __attribute__ ((aligned));

	printf("opening library handle\n");
	h = nfq_open();
	if (!h) {
		fprintf(stderr, "error during nfq_open()\n");
		exit(1);
	}

	printf("unbinding existing nf_queue handler for AF_INET (if any)\n");
	if (nfq_unbind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_unbind_pf()\n");
		exit(1);
	}

	printf("binding nfnetlink_queue as nf_queue handler for AF_INET\n");
	if (nfq_bind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_bind_pf()\n");
		exit(1);
	}

	printf("binding this socket to queue '0'\n");
	qh = nfq_create_queue(h,  0, &cb, NULL);
	if (!qh) {
		fprintf(stderr, "error during nfq_create_queue()\n");
		exit(1);
	}

	printf("setting copy_packet mode\n");
	if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
		fprintf(stderr, "can't set packet_copy mode\n");
		exit(1);
	}

	fd = nfq_fd(h);

	for (;;) {
		if ((rv = recv(fd, buf, sizeof(buf), 0)) >= 0) {
			printf("pkt received\n");
			nfq_handle_packet(h, buf, rv);
			continue;
		}
		/* if your application is too slow to digest the packets that
		 * are sent from kernel-space, the socket buffer that we use
		 * to enqueue packets may fill up returning ENOBUFS. Depending
		 * on your application, this error may be ignored. nfq_nlmsg_verdict_putPlease, see
		 * the doxygen documentation of this library on how to improve
		 * this situation.
		 */
		if (rv < 0 && errno == ENOBUFS) {
			printf("losing packets!\n");
			continue;
		}
		perror("recv failed");
		break;
	}

	printf("unbinding from queue 0\n");
	nfq_destroy_queue(qh);

#ifdef INSANE
	/* normally, applications SHOULD NOT issue this command, since
	 * it detaches other programs/sockets from AF_INET, too ! */
	printf("unbinding from AF_INET\n");
	nfq_unbind_pf(h, AF_INET);
#endif

	printf("closing library handle\n");
	nfq_close(h);

	exit(0);
}

