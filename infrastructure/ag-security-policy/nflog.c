/* Record only NFLOG headers and packet metadata in a private rolling stream. */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <endian.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { GROUP = 60, RECORDS = 2048 };
static const char *current = "current.tsv";
static const char *previous = "previous.tsv";

struct config_message {
    struct nlmsghdr header;
    struct nfgenmsg family;
    unsigned char attributes[32];
};

static int configure(int fd, unsigned int seq, uint16_t type, const void *value, size_t length)
{
    struct config_message message = {0};
    struct nlattr attr = {.nla_len = (uint16_t)(NLA_HDRLEN + length), .nla_type = type};
    message.header.nlmsg_len = (uint32_t)(NLMSG_HDRLEN + sizeof(message.family)
                                           + NLA_ALIGN(attr.nla_len));
    message.header.nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
    message.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    message.header.nlmsg_seq = seq;
    message.family.nfgen_family = AF_UNSPEC;
    message.family.res_id = htons(GROUP);
    memcpy(message.attributes, &attr, sizeof(attr));
    memcpy(message.attributes + NLA_HDRLEN, value, length);
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(fd, &message, message.header.nlmsg_len, 0,
               (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
        return -1;
    unsigned char reply[1024];
    ssize_t received = recv(fd, reply, sizeof(reply), 0);
    if (received < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        if (received >= 0)
            errno = EPROTO;
        return -1;
    }
    struct nlmsghdr response;
    struct nlmsgerr result;
    memcpy(&response, reply, sizeof(response));
    if (response.nlmsg_type != NLMSG_ERROR || response.nlmsg_seq != seq) {
        errno = EPROTO;
        return -1;
    }
    memcpy(&result, reply + NLMSG_HDRLEN, sizeof(result));
    errno = -result.error;
    return result.error;
}

static uint16_t network16(const unsigned char *bytes)
{
    return (uint16_t)((bytes[0] << 8) | bytes[1]);
}

static void interface_name(const unsigned char *value, size_t length, char *name)
{
    uint32_t index;
    if (length == sizeof(index)) {
        memcpy(&index, value, sizeof(index));
        if_indextoname(ntohl(index), name);
    }
}

struct packet {
    char source[INET6_ADDRSTRLEN], destination[INET6_ADDRSTRLEN];
    int protocol, sport, dport;
};

static int parse_packet(const unsigned char *data, size_t size, struct packet *packet)
{
    if (!size)
        return 0;
    size_t transport;
    int first_fragment = 1;
    if (data[0] >> 4 == 4 && size >= 20) {
        transport = (data[0] & 15) * 4;
        if (transport < 20)
            return 0;
        packet->protocol = data[9];
        first_fragment = !(network16(data + 6) & 0x1fff);
        inet_ntop(AF_INET, data + 12, packet->source, sizeof(packet->source));
        inet_ntop(AF_INET, data + 16, packet->destination, sizeof(packet->destination));
    } else if (data[0] >> 4 == 6 && size >= 40) {
        transport = 40;
        packet->protocol = data[6];
        inet_ntop(AF_INET6, data + 8, packet->source, sizeof(packet->source));
        inet_ntop(AF_INET6, data + 24, packet->destination, sizeof(packet->destination));
        while (size >= transport + 8) {
            const unsigned char *extension = data + transport;
            switch (packet->protocol) {
            case 0: case 43: case 60:
                transport += ((size_t)extension[1] + 1) * 8;
                break;
            case 44:
                first_fragment = !(network16(extension + 2) & 0xfff8);
                transport += 8;
                break;
            case 51:
                transport += ((size_t)extension[1] + 2) * 4;
                break;
            default:
                goto ports;
            }
            packet->protocol = extension[0];
            if (!first_fragment)
                break;
        }
    } else {
        return 0;
    }
ports:
    if (first_fragment && size >= transport + 4 &&
        (packet->protocol == IPPROTO_TCP || packet->protocol == IPPROTO_UDP)) {
        packet->sport = network16(data + transport);
        packet->dport = network16(data + transport + 2);
    }
    return 1;
}

static int record(FILE *out, const struct nlmsghdr *message)
{
    if (message->nlmsg_type != ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET))
        return 0;
    const unsigned char *data = NLMSG_DATA(message);
    const unsigned char *end = data + NLMSG_PAYLOAD(message, 0);
    const unsigned char *payload = NULL;
    size_t payload_length = 0;
    char prefix[64] = "", input[IF_NAMESIZE] = "-", output[IF_NAMESIZE] = "-";
    struct timespec stamp;
    clock_gettime(CLOCK_REALTIME, &stamp);
    const char *timestamp_source = "collector";
    for (data += NLMSG_ALIGN(sizeof(struct nfgenmsg)); data + NLA_HDRLEN <= end;) {
        struct nlattr attr;
        memcpy(&attr, data, sizeof(attr));
        if (attr.nla_len < NLA_HDRLEN || (size_t)(end - data) < (size_t)NLA_ALIGN(attr.nla_len))
            break;
        const unsigned char *value = data + NLA_HDRLEN;
        size_t length = attr.nla_len - NLA_HDRLEN;
        switch (attr.nla_type & NLA_TYPE_MASK) {
        case NFULA_PREFIX:
            if (length && length <= sizeof(prefix) && value[length - 1] == 0)
                memcpy(prefix, value, length);
            break;
        case NFULA_IFINDEX_INDEV:
            interface_name(value, length, input);
            break;
        case NFULA_IFINDEX_OUTDEV:
            interface_name(value, length, output);
            break;
        case NFULA_PAYLOAD:
            payload = value;
            payload_length = length;
            break;
        case NFULA_TIMESTAMP:
            if (length == 16) {
                uint64_t seconds, micros;
                memcpy(&seconds, value, sizeof(seconds));
                memcpy(&micros, value + 8, sizeof(micros));
                stamp.tv_sec = (time_t)be64toh(seconds);
                stamp.tv_nsec = (long)(be64toh(micros) * 1000);
                timestamp_source = "kernel";
            }
            break;
        }
        data += NLA_ALIGN(attr.nla_len);
    }
    struct packet packet = {.sport = -1, .dport = -1};
    if (strncmp(prefix, "ag1:", 4) || !parse_packet(payload, payload_length, &packet))
        return 0;
    fprintf(out, "%jd.%09ld\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n",
            (intmax_t)stamp.tv_sec, stamp.tv_nsec, timestamp_source, prefix, input, output,
            packet.source, packet.destination, packet.protocol, packet.sport, packet.dport);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || chdir(argv[1]) < 0) {
        perror("NFLOG stream directory");
        return 1;
    }
    umask(077);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    struct sockaddr_nl address = {.nl_family = AF_NETLINK};
    const struct nfulnl_msg_config_cmd cmd = {.command = NFULNL_CFG_CMD_BIND};
    const struct nfulnl_msg_config_mode mode = {.copy_range = htonl(96),
                                                .copy_mode = NFULNL_COPY_PACKET};
    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        configure(fd, 1, NFULA_CFG_CMD, &cmd, sizeof(cmd)) < 0 ||
        configure(fd, 2, NFULA_CFG_MODE, &mode, sizeof(mode)) < 0) {
        perror("NFLOG subscription");
        return 1;
    }
    FILE *out = fopen(current, "w");
    if (!out) {
        perror("NFLOG stream");
        return 1;
    }
    if (close(open("ready", O_CREAT | O_EXCL | O_WRONLY, 0600)) < 0) {
        perror("NFLOG readiness");
        return 1;
    }
    int count = 0;
    for (;;) {
        _Alignas(struct nlmsghdr) unsigned char buffer[65536];
        struct sockaddr_nl sender;
        socklen_t sender_length = sizeof(sender);
        ssize_t received = recvfrom(fd, buffer, sizeof(buffer), 0,
                                    (struct sockaddr *)&sender, &sender_length);
        if (received < 0) {
            if (errno == EINTR || errno == ENOBUFS)
                continue;
            perror("NFLOG receive");
            return 1;
        }
        if (sender.nl_pid)
            continue;
        int length = (int)received;
        for (struct nlmsghdr *msg = (struct nlmsghdr *)buffer;
             NLMSG_OK(msg, length); msg = NLMSG_NEXT(msg, length)) {
            count += record(out, msg);
            if (fflush(out) == EOF) {
                perror("NFLOG flush");
                return 1;
            }
            if (count >= RECORDS) {
                if (fclose(out) || rename(current, previous) || !(out = fopen(current, "w"))) {
                    perror("NFLOG rotation");
                    return 1;
                }
                count = 0;
            }
        }
    }
}
