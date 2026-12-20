// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)

#define IDROID_WIN_PAL_IMPL 1
#include "win_fd.h"
#include "win_posix_api.h"
#include "win_vm.h"

#include <afunix.h>
#include <iphlpapi.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

using namespace idroid::win;

constexpr int kSockNonblock = 04000;
constexpr int kSockCloexec = 02000000;
constexpr int kSockTypeMask = 0xFF;

// Linux MSG_NOSIGNAL / MSG_DONTWAIT
constexpr int kMsgDontWait = 0x40;
constexpr int kMsgNoSignal = 0x4000;

int translate_send_recv_flags(int flags) {
  int out = 0;
  if (flags & 1 /*MSG_OOB*/) out |= MSG_OOB;
  if (flags & 2 /*MSG_PEEK*/) out |= MSG_PEEK;
  if (flags & 4 /*MSG_DONTROUTE*/) out |= MSG_DONTROUTE;
  if (flags & 0x100 /*MSG_WAITALL*/) out |= MSG_WAITALL;
  (void)kMsgNoSignal;
  return out;
}

}  // namespace

extern "C" {

int idroid_win_socket(int domain, int type, int protocol) {
  fd_init();
  bool nb = (type & kSockNonblock) != 0;
  bool clo = (type & kSockCloexec) != 0;
  int stype = type & kSockTypeMask;

  // Map Linux SOCK_SEQPACKET (5) on AF_UNIX to AF_UNIX SOCK_STREAM on Windows 10+.
  int win_domain = domain;
  int win_type = stype;
  int win_proto = protocol;
  if (domain == AF_UNIX) {
    win_type = SOCK_STREAM;
    win_proto = 0;
  } else if (domain == 16 /*AF_NETLINK*/) {
    // Netlink sockets don't exist on Windows; return EAFNOSUPPORT so callers fall back cleanly.
    errno = EAFNOSUPPORT;
    return -1;
  }

  SOCKET s = WSASocketW(win_domain, win_type, win_proto, nullptr, 0, WSA_FLAG_OVERLAPPED);
  if (s == INVALID_SOCKET) {
    errno = wsa_err_to_errno(WSAGetLastError());
    return -1;
  }
  if (nb) {
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);
  }
  auto* obj = new FdObj();
  obj->kind = FdKind::Socket;
  obj->sock = s;
  obj->domain = domain;
  obj->sock_type = stype;
  obj->sock_proto = protocol;
  obj->open_flags = 2 /*O_RDWR*/ | (nb ? kSockNonblock : 0);
  int fd = fd_install(obj, 0, clo);
  if (fd < 0) obj->release();
  return fd;
}

int idroid_win_socketpair(int domain, int type, int protocol, int sv[2]) {
  (void)protocol;
  bool nb = (type & kSockNonblock) != 0;
  bool clo = (type & kSockCloexec) != 0;
  SOCKET s[2];
  if (!make_loopback_pair(s, nb)) {
    errno = EMFILE;
    return -1;
  }
  auto* o0 = new FdObj();
  o0->kind = FdKind::Socket;
  o0->sock = s[0];
  o0->domain = domain;
  o0->sock_type = type & kSockTypeMask;
  o0->open_flags = 2 | (nb ? kSockNonblock : 0);

  auto* o1 = new FdObj();
  o1->kind = FdKind::Socket;
  o1->sock = s[1];
  o1->domain = domain;
  o1->sock_type = type & kSockTypeMask;
  o1->open_flags = 2 | (nb ? kSockNonblock : 0);

  int fd0 = fd_install(o0, 0, clo);
  if (fd0 < 0) {
    o0->release();
    o1->release();
    return -1;
  }
  int fd1 = fd_install(o1, 0, clo);
  if (fd1 < 0) {
    fd_close(fd0);
    o1->release();
    return -1;
  }
  sv[0] = fd0;
  sv[1] = fd1;
  return 0;
}

int idroid_win_bind(int fd, const void* addr, uint32_t addrlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int r = bind(o->sock, static_cast<const sockaddr*>(addr), static_cast<int>(addrlen));
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_listen(int fd, int backlog) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int r = listen(o->sock, backlog);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_accept4(int fd, void* addr, uint32_t* addrlen, int flags) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int alen = addrlen ? static_cast<int>(*addrlen) : 0;
  SOCKET ns = accept(o->sock, static_cast<sockaddr*>(addr), addrlen ? &alen : nullptr);
  int err = ns == INVALID_SOCKET ? WSAGetLastError() : 0;
  int dom = o->domain;
  int stype = o->sock_type;
  int sproto = o->sock_proto;
  o->release();
  if (ns == INVALID_SOCKET) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  if (addrlen) *addrlen = static_cast<uint32_t>(alen);
  bool nb = (flags & kSockNonblock) != 0;
  bool clo = (flags & kSockCloexec) != 0;
  // Winsock accept() inherits FIONBIO from the listening socket; Linux accept4()
  // never inherits O_NONBLOCK unless SOCK_NONBLOCK is explicitly requested.
  u_long mode = nb ? 1 : 0;
  ioctlsocket(ns, FIONBIO, &mode);
  auto* child = new FdObj();
  child->kind = FdKind::Socket;
  child->sock = ns;
  child->domain = dom;
  child->sock_type = stype;
  child->sock_proto = sproto;
  child->open_flags = 2 | (nb ? kSockNonblock : 0);
  int nfd = fd_install(child, 0, clo);
  if (nfd < 0) child->release();
  return nfd;
}

int idroid_win_accept(int fd, void* addr, uint32_t* addrlen) {
  return idroid_win_accept4(fd, addr, addrlen, 0);
}

int idroid_win_connect(int fd, const void* addr, uint32_t addrlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  if (o->domain == AF_UNIX && addr && addrlen > 2) {
    const auto* un = static_cast<const sockaddr_un*>(addr);
    char pathbuf[128] = {};
    size_t plen = std::min<size_t>(addrlen - 2, sizeof(pathbuf) - 1);
    memcpy(pathbuf, un->sun_path, plen);
    std::wstring wp = normalize_win_path(pathbuf);
    if (wp.empty() || GetFileAttributesW(wp.c_str()) == INVALID_FILE_ATTRIBUTES) {
      o->release();
      errno = ENOENT;
      return -1;
    }
  }
  int r = connect(o->sock, static_cast<const sockaddr*>(addr), static_cast<int>(addrlen));
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = (err == WSAEWOULDBLOCK) ? EINPROGRESS : wsa_err_to_errno(err);
    return -1;
  }
  return 0;
}

intptr_t idroid_win_send(int fd, const void* buf, size_t len, int flags) {
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::Socket && o->kind != FdKind::Pipe)) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  vm_ensure_faulted(buf, len, false);
  bool tmp_nb = (flags & kMsgDontWait) != 0 && !(o->open_flags & kSockNonblock);
  if (tmp_nb) { u_long one = 1; ioctlsocket(o->sock, FIONBIO, &one); }
  int r = send(o->sock, static_cast<const char*>(buf),
               static_cast<int>(std::min<size_t>(len, 0x7FFFFFFF)),
               translate_send_recv_flags(flags));
  int err = r < 0 ? WSAGetLastError() : 0;
  if (tmp_nb) { u_long zero = 0; ioctlsocket(o->sock, FIONBIO, &zero); }
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return r;
}

intptr_t idroid_win_recv(int fd, void* buf, size_t len, int flags) {
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::Socket && o->kind != FdKind::Pipe)) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  vm_ensure_faulted(buf, len, true);
  bool tmp_nb = (flags & kMsgDontWait) != 0 && !(o->open_flags & kSockNonblock);
  if (tmp_nb) { u_long one = 1; ioctlsocket(o->sock, FIONBIO, &one); }
  int r = recv(o->sock, static_cast<char*>(buf),
               static_cast<int>(std::min<size_t>(len, 0x7FFFFFFF)),
               translate_send_recv_flags(flags));
  int err = r < 0 ? WSAGetLastError() : 0;
  if (tmp_nb) { u_long zero = 0; ioctlsocket(o->sock, FIONBIO, &zero); }
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return r;
}

intptr_t idroid_win_sendto(int fd, const void* buf, size_t len, int flags, const void* dest,
                           uint32_t addrlen) {
  if (!dest || addrlen == 0) return idroid_win_send(fd, buf, len, flags);
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  vm_ensure_faulted(buf, len, false);
  int r = sendto(o->sock, static_cast<const char*>(buf),
                 static_cast<int>(std::min<size_t>(len, 0x7FFFFFFF)),
                 translate_send_recv_flags(flags), static_cast<const sockaddr*>(dest),
                 static_cast<int>(addrlen));
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return r;
}

intptr_t idroid_win_recvfrom(int fd, void* buf, size_t len, int flags, void* src,
                             uint32_t* addrlen) {
  if (!src || !addrlen) return idroid_win_recv(fd, buf, len, flags);
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  vm_ensure_faulted(buf, len, true);
  int alen = static_cast<int>(*addrlen);
  int r = recvfrom(o->sock, static_cast<char*>(buf),
                   static_cast<int>(std::min<size_t>(len, 0x7FFFFFFF)),
                   translate_send_recv_flags(flags), static_cast<sockaddr*>(src), &alen);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  *addrlen = static_cast<uint32_t>(alen);
  return r;
}

intptr_t idroid_win_sendmsg(int fd, const struct idroid_msghdr* msg, int flags) {
  if (!msg) { errno = EFAULT; return -1; }
  std::vector<char> flat;
  for (size_t i = 0; i < msg->msg_iovlen; ++i) {
    const auto& iv = msg->msg_iov[i];
    if (iv.iov_len) {
      const char* p = static_cast<const char*>(iv.iov_base);
      flat.insert(flat.end(), p, p + iv.iov_len);
    }
  }
  if (msg->msg_name && msg->msg_namelen > 0) {
    return idroid_win_sendto(fd, flat.data(), flat.size(), flags, msg->msg_name, msg->msg_namelen);
  }
  return idroid_win_send(fd, flat.data(), flat.size(), flags);
}

intptr_t idroid_win_recvmsg(int fd, struct idroid_msghdr* msg, int flags) {
  if (!msg) { errno = EFAULT; return -1; }
  size_t cap = 0;
  for (size_t i = 0; i < msg->msg_iovlen; ++i) cap += msg->msg_iov[i].iov_len;
  std::vector<char> flat(cap);
  uint32_t namelen = msg->msg_namelen;
  intptr_t got = (msg->msg_name && namelen > 0)
                     ? idroid_win_recvfrom(fd, flat.data(), cap, flags, msg->msg_name, &namelen)
                     : idroid_win_recv(fd, flat.data(), cap, flags);
  if (got < 0) return -1;
  if (msg->msg_name) msg->msg_namelen = namelen;
  msg->msg_controllen = 0;
  msg->msg_flags = 0;
  size_t off = 0;
  for (size_t i = 0; i < msg->msg_iovlen && off < static_cast<size_t>(got); ++i) {
    size_t chunk = std::min(msg->msg_iov[i].iov_len, static_cast<size_t>(got) - off);
    memcpy(msg->msg_iov[i].iov_base, flat.data() + off, chunk);
    off += chunk;
  }
  return got;
}

int idroid_win_setsockopt(int fd, int level, int optname, const void* optval, uint32_t optlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  // Translate SOL_SOCKET (POSIX 1 -> Win32 0xFFFF) and common options.
  int wlevel = (level == 1) ? SOL_SOCKET : level;
  int wopt = optname;
  if (level == 1) {
    switch (optname) {
      case 2: wopt = SO_REUSEADDR; break;
      case 4: wopt = SO_ERROR; break;
      case 6: wopt = SO_BROADCAST; break;
      case 7: wopt = SO_SNDBUF; break;
      case 8: wopt = SO_RCVBUF; break;
      case 9: wopt = SO_KEEPALIVE; break;
      case 13: wopt = SO_LINGER; break;
      case 15: wopt = SO_REUSEADDR; break;  // SO_REUSEPORT -> SO_REUSEADDR
      case 20: wopt = SO_RCVTIMEO; break;
      case 21: wopt = SO_SNDTIMEO; break;
      default: break;
    }
  }
  int r = setsockopt(o->sock, wlevel, wopt, static_cast<const char*>(optval),
                     static_cast<int>(optlen));
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_getsockopt(int fd, int level, int optname, void* optval, uint32_t* optlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int wlevel = (level == 1) ? SOL_SOCKET : level;
  int wopt = optname;
  if (level == 1) {
    switch (optname) {
      case 2: wopt = SO_REUSEADDR; break;
      case 3: wopt = SO_TYPE; break;
      case 4: wopt = SO_ERROR; break;
      case 7: wopt = SO_SNDBUF; break;
      case 8: wopt = SO_RCVBUF; break;
      case 9: wopt = SO_KEEPALIVE; break;
      default: break;
    }
  }
  int olen = optlen ? static_cast<int>(*optlen) : 0;
  int r = getsockopt(o->sock, wlevel, wopt, static_cast<char*>(optval), optlen ? &olen : nullptr);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  if (optlen) *optlen = static_cast<uint32_t>(olen);
  return 0;
}

int idroid_win_getsockname(int fd, void* addr, uint32_t* addrlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int alen = addrlen ? static_cast<int>(*addrlen) : 0;
  int r = getsockname(o->sock, static_cast<sockaddr*>(addr), addrlen ? &alen : nullptr);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  if (addrlen) *addrlen = static_cast<uint32_t>(alen);
  return 0;
}

int idroid_win_getpeername(int fd, void* addr, uint32_t* addrlen) {
  FdObj* o = fd_get(fd);
  if (!o || o->kind != FdKind::Socket) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int alen = addrlen ? static_cast<int>(*addrlen) : 0;
  int r = getpeername(o->sock, static_cast<sockaddr*>(addr), addrlen ? &alen : nullptr);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  if (addrlen) *addrlen = static_cast<uint32_t>(alen);
  return 0;
}

int idroid_win_shutdown(int fd, int how) {
  FdObj* o = fd_get(fd);
  if (!o || (o->kind != FdKind::Socket && o->kind != FdKind::Pipe)) {
    if (o) o->release();
    errno = o ? ENOTSOCK : EBADF;
    return -1;
  }
  int whow = (how == 0) ? SD_RECEIVE : (how == 1 ? SD_SEND : SD_BOTH);
  int r = shutdown(o->sock, whow);
  int err = r < 0 ? WSAGetLastError() : 0;
  o->release();
  if (r < 0) {
    errno = wsa_err_to_errno(err);
    return -1;
  }
  return 0;
}

int idroid_win_inet_pton(int af, const char* src, void* dst) {
  return InetPtonA(af, src, dst);
}

const char* idroid_win_inet_ntop(int af, const void* src, char* dst, uint32_t size) {
  return InetNtopA(af, src, dst, size);
}

int idroid_win_getifaddrs(struct idroid_ifaddrs** ifap) {
  if (!ifap) return -1;
  *ifap = nullptr;
  ULONG buf_len = 32768;
  std::vector<uint8_t> buf(buf_len);
  ULONG r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                                 reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &buf_len);
  if (r == ERROR_BUFFER_OVERFLOW) {
    buf.resize(buf_len);
    r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                             reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &buf_len);
  }
  if (r != NO_ERROR) {
    errno = EIO;
    return -1;
  }
  struct idroid_ifaddrs* head = nullptr;
  for (auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); aa; aa = aa->Next) {
    for (auto* ua = aa->FirstUnicastAddress; ua; ua = ua->Next) {
      if (!ua->Address.lpSockaddr) continue;
      int fam = ua->Address.lpSockaddr->sa_family;
      if (fam != AF_INET && fam != AF_INET6) continue;
      auto* node = static_cast<struct idroid_ifaddrs*>(calloc(1, sizeof(struct idroid_ifaddrs)));
      if (!node) continue;
      char name[64];
      snprintf(name, sizeof(name), "%s",
               (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) ? "lo0" : "en0");
      node->ifa_name = strdup(name);
      node->ifa_flags = 0x1 /*IFF_UP*/ | 0x40 /*IFF_RUNNING*/ |
                        ((aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) ? 0x8u /*IFF_LOOPBACK*/ : 0u);
      size_t slen = (fam == AF_INET) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
      node->ifa_addr = malloc(slen);
      memcpy(node->ifa_addr, ua->Address.lpSockaddr, slen);
      node->ifa_netmask = calloc(1, slen);
      if (fam == AF_INET) {
        auto* nm = static_cast<sockaddr_in*>(node->ifa_netmask);
        nm->sin_family = AF_INET;
        uint32_t mask = ua->OnLinkPrefixLength ? (~0u << (32 - ua->OnLinkPrefixLength)) : 0;
        nm->sin_addr.s_addr = htonl(mask);
      } else {
        auto* nm = static_cast<sockaddr_in6*>(node->ifa_netmask);
        nm->sin6_family = AF_INET6;
        uint8_t prefix = ua->OnLinkPrefixLength;
        for (int b = 0; b < 16; ++b) {
          if (prefix >= 8) { nm->sin6_addr.s6_addr[b] = 0xFF; prefix -= 8; }
          else if (prefix > 0) { nm->sin6_addr.s6_addr[b] = static_cast<uint8_t>(0xFF << (8 - prefix)); prefix = 0; }
        }
      }
      node->ifa_next = head;
      head = node;
    }
  }
  *ifap = head;
  return 0;
}

void idroid_win_freeifaddrs(struct idroid_ifaddrs* ifa) {
  while (ifa) {
    auto* next = ifa->ifa_next;
    free(ifa->ifa_name);
    free(ifa->ifa_addr);
    free(ifa->ifa_netmask);
    free(ifa);
    ifa = next;
  }
}

unsigned int idroid_win_if_nametoindex(const char* ifname) {
  if (!ifname) return 0;
  if (strcmp(ifname, "lo") == 0 || strcmp(ifname, "lo0") == 0) return 1;
  return 2;
}

char* idroid_win_if_indextoname(unsigned int ifindex, char* ifname) {
  if (!ifname) return nullptr;
  snprintf(ifname, 16, "%s", ifindex == 1 ? "lo0" : "en0");
  return ifname;
}

}  // extern "C"

#endif  // _WIN32
