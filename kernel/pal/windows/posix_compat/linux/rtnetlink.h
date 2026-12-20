// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#define NETLINK_ROUTE 0
#define RTM_GETROUTE  26
#define RTM_NEWROUTE  24
#define RTM_GETADDR   22
#define RTM_NEWADDR   20
#define RTM_GETLINK   18
#define RTM_NEWLINK   16
#define NLM_F_REQUEST 1
#define NLM_F_DUMP    0x300
#define NLMSG_DONE    3
#define NLMSG_ERROR   2
#define RTA_DST       1
#define RTA_SRC       2
#define RTA_OIF       4
#define RTA_GATEWAY   5
#define RTA_PRIORITY  6
#define RTA_PREFSRC   7
#define RTA_TABLE     15
#define RT_TABLE_MAIN 254
#define RTN_UNICAST   1
struct nlmsghdr { uint32_t nlmsg_len; uint16_t nlmsg_type; uint16_t nlmsg_flags; uint32_t nlmsg_seq; uint32_t nlmsg_pid; };
struct rtmsg { uint8_t rtm_family, rtm_dst_len, rtm_src_len, rtm_tos, rtm_table, rtm_protocol, rtm_scope, rtm_type; uint32_t rtm_flags; };
struct rtattr { uint16_t rta_len; uint16_t rta_type; };
struct sockaddr_nl { uint16_t nl_family; uint16_t nl_pad; uint32_t nl_pid; uint32_t nl_groups; };
#define NLMSG_ALIGN(len) (((len) + 3U) & ~3U)
#define NLMSG_LENGTH(len) ((len) + NLMSG_ALIGN(sizeof(struct nlmsghdr)))
#define NLMSG_DATA(nlh) ((void*)(((char*)(nlh)) + NLMSG_LENGTH(0)))
#define NLMSG_OK(nlh, len) ((len) >= (int)sizeof(struct nlmsghdr) && (nlh)->nlmsg_len >= sizeof(struct nlmsghdr) && (nlh)->nlmsg_len <= (uint32_t)(len))
#define NLMSG_NEXT(nlh, len) ((len) -= NLMSG_ALIGN((nlh)->nlmsg_len), (struct nlmsghdr*)(((char*)(nlh)) + NLMSG_ALIGN((nlh)->nlmsg_len)))
#define NLMSG_PAYLOAD(nlh, len) ((nlh)->nlmsg_len - NLMSG_SPACE(len))
#define NLMSG_SPACE(len) NLMSG_ALIGN(NLMSG_LENGTH(len))
#define RTA_ALIGN(len) (((len) + 3U) & ~3U)
#define RTA_OK(rta, len) ((len) >= (int)sizeof(struct rtattr) && (rta)->rta_len >= sizeof(struct rtattr) && (rta)->rta_len <= (uint32_t)(len))
#define RTA_NEXT(rta, len) ((len) -= RTA_ALIGN((rta)->rta_len), (struct rtattr*)(((char*)(rta)) + RTA_ALIGN((rta)->rta_len)))
#define RTA_DATA(rta) ((void*)(((char*)(rta)) + RTA_ALIGN(sizeof(struct rtattr))))
#define RTA_PAYLOAD(rta) ((int)((rta)->rta_len) - (int)RTA_ALIGN(sizeof(struct rtattr)))
#define RTM_RTA(r) ((struct rtattr*)(((char*)(r)) + NLMSG_ALIGN(sizeof(struct rtmsg))))
#define RTM_PAYLOAD(n) NLMSG_PAYLOAD(n, sizeof(struct rtmsg))
