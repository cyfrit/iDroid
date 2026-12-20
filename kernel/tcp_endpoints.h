// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Android does not expose another process's socket endpoints through /proc.
// Keep the TCP tuples the guest kernel observed. A lookup still needs a live
// descriptor, validated by proc_info's usual access and file-type checks.
#include <cerrno>
#include <cstring>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "shm.h"

namespace idroid::tcp_endpoints {
struct Tuple {
  int32_t family;
  uint8_t state;
  uint16_t local_port, remote_port;
  in6_addr local, remote;
};
struct Entry {
  uint64_t device, inode;
  timespec created;
  Tuple tuple;
};
struct Bucket {
  shm::Lock lock;
  uint32_t next;
  Entry entries[4];
};
inline Bucket* buckets;
inline constexpr int kBuckets = 1024;

inline void init() { buckets = shm::make<Bucket>(kBuckets); }

inline bool matches(const Entry& entry, const struct stat& st) {
  return entry.device == st.st_dev && entry.inode == st.st_ino &&
         entry.created.tv_sec == st.st_ctim.tv_sec && entry.created.tv_nsec == st.st_ctim.tv_nsec;
}

inline bool lookup(const struct stat& st, Tuple& result) {
  if (!buckets) return false;
  Bucket& bucket = buckets[st.st_ino % kBuckets];
  shm::Hold h(bucket.lock);
  for (const auto& entry : bucket.entries) {
    if (!matches(entry, st)) continue;
    result = entry.tuple;
    return true;
  }
  return false;
}

inline void disconnected(int fd, const struct stat& st) {
  // A different thread can replace this descriptor before getpeername.
  // An alias can still keep the original connection alive.
  struct stat current{};
  if (fstat(fd, &current) || !S_ISSOCK(current.st_mode)) return;
  Bucket& bucket = buckets[st.st_ino % kBuckets];
  shm::Hold h(bucket.lock);
  for (auto& entry : bucket.entries)
    if (matches(entry, st) && matches(entry, current)) entry = {};
}

inline void connected(int fd) {
  if (!buckets) return;
  int proto = 0;
  socklen_t n = sizeof proto;
  if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &n) || proto != IPPROTO_TCP) return;
  struct stat st{};
  sockaddr_storage local{}, remote{};
  socklen_t a = sizeof local, b = sizeof remote;
  if (fstat(fd, &st) || !S_ISSOCK(st.st_mode) ||
      getsockname(fd, reinterpret_cast<sockaddr*>(&local), &a)) return;
  if (getpeername(fd, reinterpret_cast<sockaddr*>(&remote), &b)) {
    // A reset leaves the same open socket, so the identity alone cannot
    // invalidate its previous ESTABLISHED tuple. Keep transient errors out.
    if (errno == ENOTCONN) disconnected(fd, st);
    return;
  }
  if (local.ss_family != remote.ss_family) return;
  Tuple t{};
  // Linux TCP_INFO states to Darwin's TSI_S_* (bsd/sys/proc_info.h).
  tcp_info info{};
  n = sizeof info;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &n)) return;
  constexpr uint8_t states[] = {0, 4, 2, 3, 6, 9, 10, 0, 5, 8, 1, 7, 3};
  if (info.tcpi_state >= sizeof states) return;
  t.state = states[info.tcpi_state];
  t.family = local.ss_family;
  if (local.ss_family == AF_INET) {
    auto& l = reinterpret_cast<const sockaddr_in&>(local);
    auto& r = reinterpret_cast<const sockaddr_in&>(remote);
    t.local_port = l.sin_port;
    t.remote_port = r.sin_port;
    memcpy(t.local.s6_addr + 12, &l.sin_addr, 4);
    memcpy(t.remote.s6_addr + 12, &r.sin_addr, 4);
  } else if (local.ss_family == AF_INET6) {
    auto& l = reinterpret_cast<const sockaddr_in6&>(local);
    auto& r = reinterpret_cast<const sockaddr_in6&>(remote);
    t.local_port = l.sin6_port;
    t.remote_port = r.sin6_port;
    t.local = l.sin6_addr;
    t.remote = r.sin6_addr;
  } else return;
  struct stat current{};
  Entry snapshot{st.st_dev, st.st_ino, st.st_ctim, t};
  if (fstat(fd, &current) || !S_ISSOCK(current.st_mode) || !matches(snapshot, current)) return;
  Bucket& bucket = buckets[st.st_ino % kBuckets];
  shm::Hold h(bucket.lock);
  for (auto& entry : bucket.entries) {
    if (!matches(entry, st)) continue;
    entry.tuple = t;
    return;
  }
  bucket.entries[bucket.next++ % 4] = snapshot;
}
}  // namespace idroid::tcp_endpoints
