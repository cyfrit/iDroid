// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of APFS space-accounting interfaces in kernel/bsd_fs.cpp:
// - APFSIOC_DIR_STATS_OP (fsctl and ffsctl): traverses beyond depth 64 without following
//   symlinks, deduplicates hard links, preserves ffsctl descriptor identity across rename,
//   and sets the inconsistency flag (bit 4) when a subdirectory cannot be read;
// - ATTR_VOL_SPACEUSED: selects accounting from the resolved mount so querying a volume root
//   and a descendant on the same mount agree (Preboot, Hardware, System);
// - APFSIOC_GET_VOLUME_ROLE and ENOTSUP for unsupported APFS ioctls.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"
#include "../../kernel/proc.h"
#include "../../kernel/sandbox.h"
#include "../../kernel/shm.h"
#include "../../kernel/trap.h"

namespace idroid {
uint32_t g_log_mask = 0;
char g_exe_path[1024];
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
}  // namespace idroid

namespace idroid::trap {
bool copy_in(void* dst, uint64_t src, size_t n) {
  memcpy(dst, reinterpret_cast<const void*>(src), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  memcpy(reinterpret_cast<void*>(dst), src, n);
  return true;
}
}  // namespace idroid::trap

using namespace idroid;
using namespace idroid::trap;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static bool write_file(const std::string& p, size_t len) {
  int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return false;
  std::string buf(len, 'x');
  ssize_t w = write(fd, buf.data(), buf.size());
  close(fd);
  return w == static_cast<ssize_t>(len);
}

static Sys call_fsctl_path(const char* guest_path, uint32_t req, void* data, uint64_t opts = 0) {
  Sys out{};
  if (!apfs_fsctl(-1, reinterpret_cast<uint64_t>(guest_path), req, reinterpret_cast<uint64_t>(data), opts, &out))
    fatal("apfs_fsctl(path) did not handle %#x", req);
  return out;
}

static Sys call_ffsctl(int fd, uint32_t req, void* data, uint64_t opts = 0) {
  Sys out{};
  if (!apfs_fsctl(fd, 0, req, reinterpret_cast<uint64_t>(data), opts, &out))
    fatal("apfs_fsctl(fd) did not handle %#x", req);
  return out;
}

static bool query_vol_spaceused(const char* guest_path, uint64_t* used_out) {
  uint32_t al[6] = {5 /*ATTR_BIT_MAP_COUNT*/, 0, 0x80000000u /*ATTR_VOL_INFO*/ | 0x800000u /*ATTR_VOL_SPACEUSED*/, 0, 0, 0};
  uint8_t buf[32] = {};
  Sys out = getattrlist_path(guest_path, reinterpret_cast<uint64_t>(al), reinterpret_cast<uint64_t>(buf), sizeof buf, 0);
  if (out.err != 0) return false;
  memcpy(used_out, buf + 4, sizeof *used_out);
  return true;
}

static bool query_vol_caps(const char* guest_path, uint32_t* fmt_caps_out) {
  uint32_t al[6] = {5 /*ATTR_BIT_MAP_COUNT*/, 0, 0x80000000u /*ATTR_VOL_INFO*/ | 0x20000u /*ATTR_VOL_CAPABILITIES*/, 0, 0, 0};
  uint8_t buf[64] = {};
  Sys out = getattrlist_path(guest_path, reinterpret_cast<uint64_t>(al), reinterpret_cast<uint64_t>(buf), sizeof buf, 0);
  if (out.err != 0) return false;
  memcpy(fmt_caps_out, buf + 4, sizeof *fmt_caps_out);
  return true;
}

struct DirStatsResp {
  uint64_t flags, key, count, bytes, clones, purgeable;
  uint32_t attrs;
};

static bool parse_dir_stats(const uint8_t resp[272], DirStatsResp* r) {
  memcpy(&r->flags, resp + 0x08, 8);
  memcpy(&r->attrs, resp + 0x10, 4);
  memcpy(&r->key, resp + 0x20, 8);
  memcpy(&r->count, resp + 0x38, 8);
  memcpy(&r->bytes, resp + 0x40, 8);
  memcpy(&r->clones, resp + 0x48, 8);
  memcpy(&r->purgeable, resp + 0x50, 8);
  return true;
}

int main() {
  shm::init();
  proc::init_first(getpid());

  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root_tpl[256];
  snprintf(root_tpl, sizeof root_tpl, "%s/dirstatstest-XXXXXX", tmp);
  char* root = mkdtemp(root_tpl);
  if (!root) fatal("mkdtemp: %s", strerror(errno));

  auto mk = [&](const std::string& rel) {
    std::string full = std::string(root) + rel;
    if (mkdir(full.c_str(), 0755) != 0 && errno != EEXIST) fatal("mkdir %s: %s", full.c_str(), strerror(errno));
    return full;
  };
  mk("/private");
  mk("/private/var");
  mk("/private/var/hardware");
  mk("/private/var/hardware/sub");
  mk("/private/preboot");
  mk("/private/preboot/Cryptexes");
  mk("/private/xarts");
  std::string app = mk("/private/var/app");
  std::string outside = mk("/private/var/outside");

  path::set_root(root);

  // 1. VOL_CAP_FMT_CLONE_MAPPING is advertised in ATTR_VOL_CAPABILITIES.
  uint32_t fmt_caps = 0;
  check(query_vol_caps("/private/var", &fmt_caps) && (fmt_caps & 0x04000000u) != 0,
        "ATTR_VOL_CAPABILITIES advertises VOL_CAP_FMT_CLONE_MAPPING");

  // 2. APFSIOC_DIR_STATS_OP traverses beyond depth 64, deduplicates hard links,
  //    and does not follow symlinks to outside trees.
  check(write_file(outside + "/big.bin", 2 * 1024 * 1024), "create outside file");
  check(symlink("/private/var/outside", (app + "/escape").c_str()) == 0, "create symlink to outside dir");

  std::string deep = app;
  constexpr int kDepth = 70;
  for (int i = 0; i < kDepth; ++i) {
    deep += "/d";
    if (mkdir(deep.c_str(), 0755) != 0) fatal("mkdir deep %d: %s", i, strerror(errno));
  }
  std::string leaf = deep + "/payload.bin";
  std::string hlink = deep + "/payload_hardlink.bin";
  check(write_file(leaf, 512 * 1024), "create payload beyond depth 64");
  check(link(leaf.c_str(), hlink.c_str()) == 0, "create hard link to payload");

  struct stat leaf_st{}, app_st{};
  check(stat(leaf.c_str(), &leaf_st) == 0 && stat(app.c_str(), &app_st) == 0, "stat test files");
  const uint64_t leaf_alloc = static_cast<uint64_t>(leaf_st.st_blocks) * 512ull;

  uint8_t req_buf[272] = {};
  uint32_t op3 = 3;
  memcpy(req_buf, &op3, 4);
  Sys r = call_fsctl_path("/private/var/app", 0xc1104a71u, req_buf, 1);
  DirStatsResp ds{};
  parse_dir_stats(req_buf, &ds);
  check(r.err == 0 && ds.flags == 0x4ull && ds.attrs == 0xbu && ds.key == static_cast<uint64_t>(app_st.st_ino),
        "APFSIOC_DIR_STATS_OP succeeds with consistent SAF mode flags and inode key");
  // Entries: 70 nested dirs + 1 symlink + 2 file links = 73 entries.
  check(ds.count == static_cast<uint64_t>(kDepth + 3), "dir-stats counts all entries beyond depth 64");
  // Hard link is deduplicated and the 2 MiB outside file behind the symlink is not counted.
  check(leaf_alloc > 0 && ds.bytes >= leaf_alloc && ds.bytes < 2 * leaf_alloc,
        "dir-stats includes deep payload, deduplicates hard link, and ignores symlink target");

  // 3. ffsctl retains the descriptor's identity even after the directory is renamed and replaced.
  std::string held_dir = mk("/private/var/held");
  check(write_file(held_dir + "/only.bin", 32 * 1024), "create file inside held dir");
  struct stat held_st{}, only_st{};
  check(stat(held_dir.c_str(), &held_st) == 0 && stat((held_dir + "/only.bin").c_str(), &only_st) == 0, "stat held dir");
  int dfd = open(held_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  check(dfd >= 0, "open held dir");
  std::string moved_dir = std::string(root) + "/private/var/held_moved";
  check(rename(held_dir.c_str(), moved_dir.c_str()) == 0, "rename held dir");
  check(symlink("/private/var/outside", held_dir.c_str()) == 0, "replace old path with symlink");

  memset(req_buf, 0, sizeof req_buf);
  memcpy(req_buf, &op3, 4);
  r = call_ffsctl(dfd, 0xc1104a71u, req_buf, 0);
  parse_dir_stats(req_buf, &ds);
  close(dfd);
  const uint64_t only_alloc = static_cast<uint64_t>(only_st.st_blocks) * 512ull;
  check(r.err == 0 && ds.flags == 0x4ull && ds.key == static_cast<uint64_t>(held_st.st_ino) &&
            ds.count == 1 && ds.bytes == only_alloc,
        "ffsctl APFSIOC_DIR_STATS_OP keeps descriptor identity after rename/symlink replacement");

  // 4. Incomplete directory scan sets bit 4 (DIR_STATS_POSSIBLY_INCONSISTENT) when non-root.
  if (geteuid() != 0) {
    std::string partial = mk("/private/var/partial");
    std::string locked = mk("/private/var/partial/locked");
    check(write_file(locked + "/secret.bin", 16 * 1024), "create file in locked subdir");
    check(chmod(locked.c_str(), 0000) == 0, "chmod 0000 on locked subdir");
    memset(req_buf, 0, sizeof req_buf);
    memcpy(req_buf, &op3, 4);
    r = call_fsctl_path("/private/var/partial", 0xc1104a71u, req_buf, 1);
    parse_dir_stats(req_buf, &ds);
    chmod(locked.c_str(), 0755);
    check(r.err == 0 && (ds.flags & 0x4ull) != 0 && (ds.flags & 0x10ull) != 0,
          "unreadable subdirectory marks APFSIOC_DIR_STATS_OP flags possibly inconsistent");
  }

  // 5. APFSIOC_DIR_STATS_OP op != 3 and unsupported APFS ioctls return ENOTSUP.
  memset(req_buf, 0, sizeof req_buf);
  uint32_t op1 = 1;
  memcpy(req_buf, &op1, 4);
  r = call_fsctl_path("/private/var/app", 0xc1104a71u, req_buf, 1);
  check(r.err == darwin::ENOTSUP_, "APFSIOC_DIR_STATS_OP op 1 returns ENOTSUP");
  uint8_t dummy[256] = {};
  check(call_fsctl_path("/private/var", 0xc0684a87u, dummy, 0).err == darwin::ENOTSUP_,
        "APFSIOC_CLONEGROUP_ITERATE returns ENOTSUP");
  check(call_fsctl_path("/private/var", 0xc0f84a7eu, dummy, 0).err == darwin::ENOTSUP_,
        "APFSIOC_SPEC_TELEM_OP returns ENOTSUP");

  // 6. APFSIOC_GET_VOLUME_ROLE maps mounts to APFS roles.
  auto check_role = [&](const char* p, uint16_t want, const char* what) {
    uint16_t role = 0xffff;
    Sys sr = call_fsctl_path(p, 0x40024a6cu, &role, 0);
    check(sr.err == 0 && role == want, what);
  };
  check_role("/", 0x0001, "role of / is System (0x0001)");
  check_role("/private/var", 0x0040, "role of /private/var is Data (0x0040)");
  check_role("/private/preboot", 0x0010, "role of /private/preboot is Preboot (0x0010)");
  check_role("/private/var/hardware", 0x0140, "role of /private/var/hardware is Hardware (0x0140)");

  // 7. ATTR_VOL_SPACEUSED agrees between mount root and descendants on the same volume.
  std::string pb_file = std::string(root) + "/private/preboot/Cryptexes/os.dmg";
  std::string hw_file = std::string(root) + "/private/var/hardware/sub/hw.bin";
  check(write_file(pb_file, 128 * 1024), "create preboot payload");
  check(write_file(hw_file, 16 * 1024), "create hardware payload");
  struct stat pb_st{}, hw_st{};
  check(stat(pb_file.c_str(), &pb_st) == 0 && stat(hw_file.c_str(), &hw_st) == 0, "stat volume payloads");
  const uint64_t pb_alloc = static_cast<uint64_t>(pb_st.st_blocks) * 512ull;
  const uint64_t hw_alloc = static_cast<uint64_t>(hw_st.st_blocks) * 512ull;

  uint64_t sys_root = 1, sys_xarts = 1, pb_root = 0, pb_child = 0, hw_root = 0, hw_child = 0;
  check(query_vol_spaceused("/", &sys_root) && query_vol_spaceused("/private/xarts", &sys_xarts) &&
            sys_root == 0 && sys_xarts == 0,
        "ATTR_VOL_SPACEUSED on / and /private/xarts agree (0)");
  check(query_vol_spaceused("/private/preboot", &pb_root) &&
            query_vol_spaceused("/private/preboot/Cryptexes", &pb_child) &&
            pb_alloc > 0 && pb_root >= pb_alloc && pb_root == pb_child,
        "ATTR_VOL_SPACEUSED on /private/preboot and /private/preboot/Cryptexes agree");
  check(query_vol_spaceused("/private/var/hardware", &hw_root) &&
            query_vol_spaceused("/private/var/hardware/sub", &hw_child) &&
            hw_alloc > 0 && hw_root >= hw_alloc && hw_root == hw_child,
        "ATTR_VOL_SPACEUSED on /private/var/hardware and descendant agree");

  std::string rm = std::string("rm -rf ") + root;
  if (system(rm.c_str()) != 0) {}

  if (failures) {
    fprintf(stderr, "%d failures\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
