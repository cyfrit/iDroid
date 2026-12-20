// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of set_owner and set_guest_flags (kernel/darwin.cpp) on special files, and of
// where and how the creation time is kept (set_guest_crtime/get_guest_crtime) and moved
// back (lower_guest_crtime). Linux forbids user.* extended attributes (EPERM) on anything
// other than regular files and directories (Unix domain sockets, FIFOs, symbolic links). Callers that forward helper
// errors (such as setattrlist() with ATTR_CMN_OWNERID/GRPID/FLAGS and chflags()/fchflags())
// otherwise fail with EPERM on special files.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <thread>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
  abort();
}
}  // namespace idroid

using namespace idroid;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[256];
  snprintf(dir, sizeof dir, "%s/xattrtest.XXXXXX", tmp);
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 2;
  }
  path::set_root(dir);

  char reg[512], sock[512], fifo[512], lnk[512], missing[512];
  snprintf(reg, sizeof reg, "%s/reg", dir);
  snprintf(sock, sizeof sock, "%s/s.sock", dir);
  snprintf(fifo, sizeof fifo, "%s/p.fifo", dir);
  snprintf(lnk, sizeof lnk, "%s/lnk", dir);
  snprintf(missing, sizeof missing, "%s/does-not-exist", dir);

  int rfd = open(reg, O_CREAT | O_RDWR, 0644);
  check(rfd >= 0, "create regular file");
  if (rfd >= 0) {
    check(darwin::set_owner(reg, -1, 0, 1, false) == 0, "set_owner on regular file");
    check(darwin::set_owner(reg, -1, 0, 0, false) == 0, "reset set_owner on regular file");
    check(darwin::set_guest_flags(reg, -1, 0x20, false) == 0, "set_guest_flags on regular file");
    check(darwin::set_guest_flags(reg, -1, 0, false) == 0, "clear set_guest_flags on regular file");
    close(rfd);
  }

  // Unix domain socket (fd checks always run; path checks skip only if host SELinux denies bind).
  int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
  check(sfd >= 0, "create Unix socket");
  if (sfd >= 0) {
    check(darwin::set_owner(nullptr, sfd, 0, 1) == 0, "set_owner(fd) on Unix socket");
    check(darwin::set_guest_flags(nullptr, sfd, 0x20) == 0, "set_guest_flags(fd) on Unix socket");
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", sock);
    if (bind(sfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) == 0) {
      printf("ok bind Unix socket\n");
      check(darwin::set_owner(sock, -1, 0, 1, false) == 0, "set_owner(nofollow) on Unix socket");
      check(darwin::set_owner(sock, -1, 0, 1, true) == 0, "set_owner(follow) on Unix socket");
      check(darwin::set_owner(sock, -1, 0, 0, false) == 0, "reset set_owner on Unix socket");
      check(darwin::set_guest_flags(sock, -1, 0x20, false) == 0, "set_guest_flags on Unix socket");
    } else if (errno == EACCES) {
      printf("skip bound Unix socket path checks (EACCES in %s)\n", dir);
    } else {
      check(false, "bind Unix socket");
    }
    close(sfd);
  }

  if (mkfifo(fifo, 0644) == 0) {
    printf("ok create FIFO\n");
    check(darwin::set_owner(fifo, -1, 0, 1, false) == 0, "set_owner on FIFO");
    check(darwin::set_guest_flags(fifo, -1, 0x20, false) == 0, "set_guest_flags on FIFO");
  } else if (errno == EACCES) {
    printf("skip FIFO checks (EACCES in %s)\n", dir);
  } else {
    check(false, "create FIFO");
  }

  check(symlink("reg", lnk) == 0, "create symlink");
  int flags = darwin::O_SYMLINK_ | darwin::O_NONBLOCK_;
  int fd = open(reg, darwin::open_flags_to_linux(flags, reg));
  check(fd >= 0 && fsetxattr(fd, "user.probe", "1", 1, 0) == 0 && fremovexattr(fd, "user.probe") == 0,
        "O_SYMLINK allows descriptor xattrs on a regular file");
  if (fd >= 0) close(fd);
  fd = open(lnk, darwin::open_flags_to_linux(flags, lnk));
  struct stat st;
  check(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode), "O_SYMLINK opens the link itself");
  if (fd >= 0) close(fd);
  check(darwin::set_owner(lnk, -1, 0, 1, false) == 0, "set_owner(nofollow) on symlink");
  check(darwin::set_guest_flags(lnk, -1, 0x20, false) == 0, "set_guest_flags(nofollow) on symlink");

  // Restrictive guest modes (e.g. 0440 read-only package files) keep host files owner-writable,
  // allowing subsequent set_owner xattr updates and persisting 0440 across stat/apply_guest_mode.
  check(darwin::set_guest_mode(reg, -1, 0440) == 0, "set_guest_mode 0440");
  check(stat(reg, &st) == 0 && (st.st_mode & 0600) == 0600,
        "host inode keeps 0600 owner-writable");
  check(darwin::set_owner(reg, -1, 0, 0) == 0 && darwin::set_owner(reg, -1, 501, 501) == 0,
        "set_owner xattr succeeds on 0440 guest-mode file");
  check(stat(reg, &st) == 0, "stat 0440 file");
  darwin::apply_guest_mode(st, reg, -1);
  check((st.st_mode & 07777) == 0440 && st.st_uid == 501 && st.st_gid == 501,
        "apply_guest_mode restores 0440 and uid 501");

  darwin::Owner jb = darwin::default_owner("/root/private/var/jb/usr/bin/dpkg", -1);
  check(jb.uid == 0 && jb.gid == 0, "/private/var/jb defaults to root:wheel (0:0)");
  jb = darwin::default_owner("/root/private/var/jb/var/mobile/Library", -1);
  check(jb.uid == 501 && jb.gid == 501, "/private/var/jb/var/mobile defaults to mobile:mobile (501:501)");

  // Error handling for missing paths and invalid descriptors is preserved.
  check(darwin::set_owner(missing, -1, 0, 1, false) == darwin::ENOENT_, "set_owner ENOENT on missing path");
  check(darwin::set_owner(nullptr, 9999, 0, 1) == darwin::EBADF_, "set_owner EBADF on bad fd");
  check(darwin::set_guest_flags(missing, -1, 0x20, false) == darwin::ENOENT_, "set_guest_flags ENOENT on missing path");

  // The creation time (set_guest_crtime/get_guest_crtime): kept on a macOS guest's writable
  // /Applications and /System/Volumes/Data, refused on its sealed System volume, and read
  // through a descriptor after the file is unlinked or opened with O_PATH.
  darwin::g_macos_ssv = true;
  char apps[512], app[512], sys[512], data[512], datafile[512], sealed[512];
  snprintf(apps, sizeof apps, "%s/Applications", dir);
  snprintf(app, sizeof app, "%s/Applications/a", dir);
  snprintf(sys, sizeof sys, "%s/System", dir);
  snprintf(sealed, sizeof sealed, "%s/System/s", dir);
  snprintf(data, sizeof data, "%s/System/Volumes", dir);
  mkdir(apps, 0755);
  mkdir(sys, 0755);
  mkdir(data, 0755);
  snprintf(data, sizeof data, "%s/System/Volumes/Data", dir);
  mkdir(data, 0755);
  snprintf(datafile, sizeof datafile, "%s/System/Volumes/Data/d", dir);
  close(open(app, O_CREAT | O_RDWR, 0644));
  close(open(datafile, O_CREAT | O_RDWR, 0644));
  close(open(sealed, O_CREAT | O_RDWR, 0644));
  int64_t sec = 0, nsec = 0;
  check(darwin::set_guest_crtime(app, -1, 1600000000, 5) == 0 && darwin::get_guest_crtime(app, -1, true, &sec, &nsec) &&
            sec == 1600000000 && nsec == 5,
        "creation time round trip under /Applications on macOS");
  check(darwin::set_guest_crtime(datafile, -1, 1600000001, 6) == 0 &&
            darwin::get_guest_crtime(datafile, -1, true, &sec, &nsec) && sec == 1600000001 && nsec == 6,
        "creation time round trip under /System/Volumes/Data on macOS");
  check(darwin::set_guest_crtime(sealed, -1, 1, 0) == darwin::EROFS_, "creation time refused on the sealed System volume");
  char hardware[512];
  snprintf(hardware, sizeof hardware, "%s/System/Volumes/Hardware", dir);
  mkdir(hardware, 0755);
  check(!darwin::is_macos_sealed_guest_path("/System/Volumes/Hardware/config") &&
            darwin::is_macos_sealed_guest_path("/System/Volumes/HardwareOther") &&
            darwin::is_macos_sealed_guest_path("/System/Volumes"),
        "the Hardware volume, but not its parent or a similar name, is writable");
  int hfd = open(hardware, O_RDONLY | O_DIRECTORY);
  check(hfd >= 0 && !darwin::is_macos_sealed_fd(hfd) &&
            darwin::set_guest_flags(hardware, -1, 0x20, false) == 0 &&
            darwin::get_guest_flags(hardware, -1, false) == 0x20,
        "Hardware flags survive a round trip and agree with descriptor policy");
  if (hfd >= 0) close(hfd);
  rmdir(hardware);
  check(darwin::set_guest_flags(datafile, -1, 0x20, false) == 0 &&
            darwin::get_guest_flags(datafile, -1, false) == 0x20,
        "writable Mac Data files keep guest flags");
  uint32_t first = 0, again = 0;
  int doc = open(datafile, O_RDWR);
  const uint32_t tracked = darwin::UF_TRACKED_;
  check(doc >= 0 && !darwin::set_guest_flags(nullptr, doc, tracked) &&
            darwin::get_guest_flags(datafile, -1, false, &first) == tracked && first,
        "enabling Mac document tracking allocates a nonzero ID");
  check(!darwin::set_guest_flags(datafile, -1, tracked | 0x20) &&
            darwin::get_guest_flags(nullptr, doc, true, &again) == (tracked | 0x20) && first == again,
        "changing unrelated flags keeps the ID across paths and descriptors");
  int pinned = open(datafile, O_PATH);
  check(pinned >= 0 && darwin::get_guest_flags(nullptr, pinned, false, &again) == (tracked | 0x20) && first == again,
        "O_PATH reports the same document ID");
  if (pinned >= 0) close(pinned);
  check(!darwin::set_guest_flags(datafile, -1, 0) &&
            !darwin::get_guest_flags(nullptr, doc, true, &again) && !again &&
            !darwin::set_guest_flags(datafile, -1, tracked) &&
            darwin::get_guest_flags(nullptr, doc, true, &again) == tracked && again && first != again,
        "turning tracking off and back on cannot revive earlier revisions");
  if (doc >= 0) close(doc);
  check(darwin::set_owner(app, -1, 501, 20, false) == 0, "record the owner of an installed Mac application");
  struct stat app_st{};
  bool have_app = lstat(app, &app_st) == 0;
  if (have_app) darwin::apply_guest_mode(app_st, app, -1, false);
  check(have_app && app_st.st_uid == 501 && app_st.st_gid == 20, "installed Mac application retains its recorded owner");
  int afd = open(app, O_RDONLY);
  check(afd >= 0 && darwin::get_guest_crtime(nullptr, afd, true, &sec, &nsec) && sec == 1600000000,
        "creation time by descriptor alone under /Applications on macOS");
  if (afd >= 0) close(afd);

  // A Mac user's home is the user's and their primary group's: darwin:staff (501:20), as fwprep
  // provisions darwin and XNU reports it, where nothing is recorded. What darwin creates or
  // chowns is recorded all the same, so it keeps its owner when it moves out of the home.
  char users[512], home[512], doc_in_home[512], shared[512];
  snprintf(users, sizeof users, "%s/Users", dir);
  snprintf(home, sizeof home, "%s/Users/darwin", dir);
  snprintf(doc_in_home, sizeof doc_in_home, "%s/Users/darwin/notes.txt", dir);
  snprintf(shared, sizeof shared, "%s/Users/Shared", dir);
  mkdir(users, 0755);
  mkdir(home, 0750);
  mkdir(shared, 01777);
  close(open(doc_in_home, O_CREAT | O_RDWR, 0644));
  auto owner_of = [](const char* path, int fd) {
    struct stat s{};
    if (fd >= 0 ? fstat(fd, &s) : lstat(path, &s)) return darwin::Owner{~0u, ~0u};
    darwin::apply_guest_mode(s, fd >= 0 ? nullptr : path, fd, false);
    return darwin::Owner{s.st_uid, s.st_gid};
  };
  auto recorded = [](const char* path) { return lgetxattr(path, "user.idroid.owner", nullptr, 0) >= 0; };
  darwin::Owner o = owner_of(home, -1);
  check(o.uid == 501 && o.gid == 20 && !recorded(home), "a Mac home folder defaults to darwin:staff (501:20)");
  o = owner_of(doc_in_home, -1);
  check(o.uid == 501 && o.gid == 20, "a file in a Mac home defaults to darwin:staff (501:20)");
  int hdfd = open(home, O_RDONLY | O_DIRECTORY);
  o = owner_of(nullptr, hdfd);
  check(hdfd >= 0 && o.uid == 501 && o.gid == 20, "a Mac home folder by descriptor is darwin:staff (501:20)");
  if (hdfd >= 0) close(hdfd);
  int hffd = open(doc_in_home, O_RDONLY);
  o = owner_of(nullptr, hffd);
  check(hffd >= 0 && o.uid == 501 && o.gid == 20, "a file in a Mac home by descriptor is darwin:staff (501:20)");
  o = darwin::default_owner(shared);
  check(o.uid == 0 && o.gid == 0 && owner_of(shared, -1).gid == 0, "/Users/Shared stays root:wheel on macOS");
  check(darwin::set_owner(doc_in_home, -1, 501, 20, false, true) == 0 && recorded(doc_in_home),
        "a file darwin creates in its home records darwin:staff");
  check(darwin::set_owner(doc_in_home, -1, 501, 501, false) == 0 && recorded(doc_in_home), "an explicit 501:501 is recorded on macOS");
  o = owner_of(doc_in_home, -1);
  check(o.uid == 501 && o.gid == 501, "an explicit 501:501 reads back by path on macOS");
  o = owner_of(nullptr, hffd);
  check(o.uid == 501 && o.gid == 501, "an explicit 501:501 reads back by descriptor on macOS");
  o = {};
  check(darwin::set_owner(nullptr, hffd, 501, 20) == 0 && recorded(doc_in_home) &&
            (o = owner_of(doc_in_home, -1)).uid == 501 && o.gid == 20,
        "chown back to darwin:staff by descriptor is recorded and reads back");
  check(darwin::set_owner(home, -1, 501, 20, false) == 0 && recorded(home) && owner_of(home, -1).gid == 20,
        "chown darwin:staff of a home is recorded");
  if (hffd >= 0) close(hffd);

  // A rename is no owner change (XNU), and it writes nothing: what darwin made keeps its record
  // wherever it goes; root's default (root:wheel outside a home) is still left unrecorded.
  auto is = [&](const char* path, uint32_t uid, uint32_t gid) {
    darwin::Owner w = owner_of(path, -1);
    return w.uid == uid && w.gid == gid;
  };
  char ptmp[512], made[512], out[512], back[512];
  snprintf(ptmp, sizeof ptmp, "%s/private", dir);
  mkdir(ptmp, 0755);
  snprintf(ptmp, sizeof ptmp, "%s/private/tmp", dir);
  mkdir(ptmp, 01777);
  snprintf(made, sizeof made, "%s/made", home);
  snprintf(out, sizeof out, "%s/made", ptmp);
  snprintf(back, sizeof back, "%s/back", home);
  close(open(made, O_CREAT | O_RDWR, 0600));
  check(darwin::set_owner(made, -1, 501, 20, false, true) == 0 && rename(made, out) == 0 && is(out, 501, 20),
        "darwin's new home file moved to /private/tmp stays darwin:staff");
  check(rename(out, back) == 0 && is(back, 501, 20), "moved back into the home it is still darwin:staff");
  unlink(back);
  char rootfile[512], rootinhome[512], rootout[512];
  snprintf(rootfile, sizeof rootfile, "%s/rootfile", ptmp);
  close(open(rootfile, O_CREAT | O_RDWR, 0600));
  check(darwin::set_owner(rootfile, -1, 0, 0, false, true) == 0 && !recorded(rootfile) && is(rootfile, 0, 0),
        "root's new file outside a home records nothing (root:wheel is the default there)");
  unlink(rootfile);
  snprintf(rootinhome, sizeof rootinhome, "%s/rootfile", home);
  snprintf(rootout, sizeof rootout, "%s/rootfile", ptmp);
  close(open(rootinhome, O_CREAT | O_RDWR, 0600));
  check(darwin::set_owner(rootinhome, -1, 0, 0, false, true) == 0 && recorded(rootinhome) &&
            rename(rootinhome, rootout) == 0 && is(rootout, 0, 0),
        "root's new file in the home is recorded and stays root:wheel when moved out");
  unlink(rootout);

  // A folder darwin made, moved out: what it holds keeps its owner, at any depth, also what is
  // made in it while it moves, and nothing in it is written (its change time, which a file
  // without a recorded creation time reports as that, stays).
  char folder[512], moved[512], nested[512];
  snprintf(folder, sizeof folder, "%s/Folder", home);
  snprintf(moved, sizeof moved, "%s/Folder", ptmp);
  mkdir(folder, 0755);
  darwin::set_owner(folder, -1, 501, 20, false, true);
  int ffd = open(folder, O_RDONLY | O_DIRECTORY);
  int deep = ffd >= 0 ? dup(ffd) : -1;
  constexpr int kDepth = 70;
  for (int i = 0; i < kDepth && deep >= 0; ++i) {
    mkdirat(deep, "d", 0755);
    int next = openat(deep, "d", O_RDONLY | O_DIRECTORY);
    close(deep);
    deep = next;
    if (deep >= 0) darwin::set_owner(nullptr, deep, 501, 20, true, true);
  }
  int leaf = deep >= 0 ? openat(deep, "leaf", O_CREAT | O_RDWR, 0600) : -1;
  if (leaf >= 0) {
    darwin::set_owner(nullptr, leaf, 501, 20, true, true);
    close(leaf);
  }
  struct stat leaf_before{};
  check(deep >= 0 && fstatat(deep, "leaf", &leaf_before, 0) == 0, "a file 70 folders deep in the home");
  if (deep >= 0) close(deep);
  std::atomic<bool> go{false};
  std::atomic<int> made_while{0};
  std::thread maker([&] {
    while (!go.load()) {}
    for (int i = 0; i < 200; ++i) {
      char name[32];
      snprintf(name, sizeof name, "while%d", i);
      int f = openat(ffd, name, O_CREAT | O_RDWR, 0600);
      if (f < 0) continue;
      darwin::set_owner(nullptr, f, 501, 20, true, true);  // as open() does for a new file
      close(f);
      made_while.fetch_add(1);
    }
  });
  go.store(true);
  const bool renamed = rename(folder, moved) == 0;
  maker.join();
  check(renamed && is(moved, 501, 20), "a folder darwin made, moved out of the home, stays darwin:staff");
  char path_buf[1024];
  int stayed = 0;
  for (int i = 0; i < 200; ++i) {
    snprintf(path_buf, sizeof path_buf, "%s/while%d", moved, i);
    if (access(path_buf, F_OK) == 0 && is(path_buf, 501, 20)) ++stayed;
    unlink(path_buf);
  }
  check(made_while.load() == 200 && stayed == 200, "files made in a folder while it moves out of the home stay darwin:staff");
  deep = open(moved, O_RDONLY | O_DIRECTORY);
  for (int i = 0; i < kDepth && deep >= 0; ++i) {
    int next = openat(deep, "d", O_RDONLY | O_DIRECTORY);
    close(deep);
    deep = next;
  }
  struct stat leaf_after{};
  bool leaf_ok = deep >= 0 && fstatat(deep, "leaf", &leaf_after, 0) == 0;
  if (leaf_ok) {
    snprintf(path_buf, sizeof path_buf, "/proc/self/fd/%d/leaf", deep);
    struct stat g = leaf_after;
    darwin::apply_guest_mode(g, path_buf, -1, false);
    leaf_ok = g.st_uid == 501 && g.st_gid == 20;
  }
  check(leaf_ok, "a file 70 folders deep keeps darwin:staff when the folder moves out of the home");
  check(leaf_ok && leaf_after.st_ctim.tv_sec == leaf_before.st_ctim.tv_sec &&
            leaf_after.st_ctim.tv_nsec == leaf_before.st_ctim.tv_nsec,
        "moving the folder writes nothing in it: the nested file's change time stays");
  // Take the tree down from the bottom.
  for (int level = kDepth; deep >= 0 && level >= 0; --level) {
    unlinkat(deep, "leaf", 0);
    unlinkat(deep, "d", AT_REMOVEDIR);
    int up = openat(deep, "..", O_RDONLY | O_DIRECTORY);
    close(deep);
    deep = level ? up : (close(up), -1);
  }
  rmdir(moved);
  if (ffd >= 0) close(ffd);
  rmdir(ptmp);
  snprintf(ptmp, sizeof ptmp, "%s/private", dir);
  rmdir(ptmp);

  darwin::g_macos_ssv = false;
  check(!darwin::get_guest_crtime(app, -1, true, &sec, &nsec), "no creation time lookup under /Applications on iOS");

  // iOS is unchanged: mobile's files are mobile:mobile (501:501), and that pair goes unrecorded.
  char mobile[512], mobile_file[512];
  snprintf(mobile, sizeof mobile, "%s/private", dir);
  mkdir(mobile, 0755);
  snprintf(mobile, sizeof mobile, "%s/private/var", dir);
  mkdir(mobile, 0755);
  snprintf(mobile, sizeof mobile, "%s/private/var/mobile", dir);
  mkdir(mobile, 0755);
  snprintf(mobile_file, sizeof mobile_file, "%s/private/var/mobile/m", dir);
  close(open(mobile_file, O_CREAT | O_RDWR, 0644));
  o = owner_of(mobile_file, -1);
  check(o.uid == 501 && o.gid == 501, "iOS mobile's file defaults to mobile:mobile (501:501)");
  int mfd = open(mobile_file, O_RDONLY);
  o = owner_of(nullptr, mfd);
  check(mfd >= 0 && o.uid == 501 && o.gid == 501, "iOS mobile's file by descriptor is mobile:mobile (501:501)");
  if (mfd >= 0) close(mfd);
  check(darwin::set_owner(mobile_file, -1, 501, 501, false) == 0 && !recorded(mobile_file),
        "iOS mobile:mobile is the default and is not recorded");
  check(darwin::set_owner(mobile_file, -1, 501, 20, false) == 0 && recorded(mobile_file) &&
            owner_of(mobile_file, -1).gid == 20,
        "iOS 501:20 is recorded and read back");
  lremovexattr(doc_in_home, "user.idroid.owner");
  o = owner_of(doc_in_home, -1);
  check(o.uid == 501 && o.gid == 501, "a /Users file with no record outside a Mac guest is 501:501");
  char mobile_made[512];
  snprintf(mobile_made, sizeof mobile_made, "%s/private/var/mobile/made", dir);
  close(open(mobile_made, O_CREAT | O_RDWR, 0600));
  check(darwin::set_owner(mobile_made, -1, 501, 501, false, true) == 0 && !recorded(mobile_made),
        "iOS mobile's new file in its home records nothing, as before");
  unlink(mobile_made);
  unlink(mobile_file);
  rmdir(mobile);
  snprintf(mobile, sizeof mobile, "%s/private/var", dir);
  rmdir(mobile);
  snprintf(mobile, sizeof mobile, "%s/private", dir);
  rmdir(mobile);
  unlink(doc_in_home);
  rmdir(home);
  rmdir(shared);
  rmdir(users);

  int cfd = open(reg, O_CREAT | O_RDWR, 0644);
  int pfd = open(reg, O_PATH);
  check(cfd >= 0 && pfd >= 0 && darwin::set_guest_crtime(nullptr, cfd, 1500000000, 7) == 0, "set creation time by descriptor");
  unlink(reg);
  char gone[600];
  snprintf(gone, sizeof gone, "%s (deleted)", reg);
  sec = nsec = 0;
  check(darwin::get_guest_crtime(gone, cfd, true, &sec, &nsec) && sec == 1500000000 && nsec == 7,
        "creation time through the descriptor of an unlinked file");
  sec = nsec = 0;
  check(darwin::get_guest_crtime(gone, pfd, true, &sec, &nsec) && sec == 1500000000 && nsec == 7,
        "creation time through an O_PATH descriptor of an unlinked file");
  if (cfd >= 0) close(cfd);
  if (pfd >= 0) close(pfd);

  // A directory opened with O_SYMLINK is an O_PATH descriptor; read without following
  // (getattrlist's FSOPT_NOFOLLOW), it is still no link and keeps its creation time.
  char bdir[512];
  snprintf(bdir, sizeof bdir, "%s/born", dir);
  mkdir(bdir, 0755);
  int dfd = open(bdir, darwin::open_flags_to_linux(darwin::O_SYMLINK_, bdir));
  sec = nsec = 0;
  check(dfd >= 0 && fcntl(dfd, F_GETFL) & O_PATH, "O_SYMLINK opens a directory as O_PATH");
  check(darwin::set_guest_crtime(bdir, -1, 1500000001, 8) == 0 &&
            darwin::get_guest_crtime(nullptr, dfd, false, &sec, &nsec) && sec == 1500000001 && nsec == 8,
        "creation time through a directory's O_PATH descriptor, not followed");
  if (dfd >= 0) close(dfd);
  rmdir(bdir);

  // iOS's immutable trees: no creation time is written where none is read, by name or by
  // setattrlist's /proc/self/fd/N name of the file.
  char app2[512];
  snprintf(app2, sizeof app2, "%s/Applications/b", dir);
  close(open(app2, O_CREAT | O_RDWR, 0644));
  int64_t raw[2];
  check(darwin::set_guest_crtime(app2, -1, 1600000002, 0) == 0 &&
            getxattr(app2, "user.idroid.crtime", raw, sizeof raw) < 0,
        "no creation time written under /Applications on iOS");
  int a2fd = open(app2, O_PATH);
  char a2proc[64];
  snprintf(a2proc, sizeof a2proc, "/proc/self/fd/%d", a2fd);
  check(a2fd >= 0 && darwin::set_guest_crtime(a2proc, -1, 1600000003, 0) == 0 &&
            getxattr(app2, "user.idroid.crtime", raw, sizeof raw) < 0,
        "no creation time written under /Applications on iOS through /proc/self/fd");
  if (a2fd >= 0) close(a2fd);
  unlink(app2);

  // A modification time set before the creation time takes it back with it (XNU, APFS); a
  // later one leaves it. With none recorded, the change time from before is the creation time.
  char early[512];
  snprintf(early, sizeof early, "%s/early", dir);
  close(open(early, O_CREAT | O_RDWR, 0644));
  struct stat before;
  auto set_mtime = [&](int64_t s, long ns) {
    stat(early, &before);
    struct timespec t[2] = {{0, UTIME_OMIT}, {static_cast<time_t>(s), ns}};
    utimensat(AT_FDCWD, early, t, 0);
    darwin::lower_guest_crtime(early, -1, before.st_ctim);
  };
  darwin::set_guest_crtime(early, -1, 1600000000, 0);
  set_mtime(1500000000, 4);
  sec = nsec = 0;
  check(darwin::get_guest_crtime(early, -1, true, &sec, &nsec) && sec == 1500000000 && nsec == 4,
        "an earlier modification time moves the creation time back");
  set_mtime(1700000000, 0);
  check(darwin::get_guest_crtime(early, -1, true, &sec, &nsec) && sec == 1500000000 && nsec == 4,
        "a later modification time leaves the creation time");
  darwin::set_guest_crtime(early, -1, 4000000000, 0);
  int efd = open(early, O_RDWR);
  stat(early, &before);
  futimens(efd, nullptr);
  darwin::lower_guest_crtime(nullptr, efd, before.st_ctim);
  struct stat now_st;
  fstat(efd, &now_st);
  check(darwin::get_guest_crtime(nullptr, efd, true, &sec, &nsec) && sec == now_st.st_mtim.tv_sec &&
            nsec == now_st.st_mtim.tv_nsec,
        "the current time moves a creation time ahead of it back, by descriptor");
  if (efd >= 0) close(efd);
  unlink(early);
  close(open(early, O_CREAT | O_RDWR, 0644));
  set_mtime(1500000000, 5);
  check(darwin::get_guest_crtime(early, -1, true, &sec, &nsec) && sec == 1500000000 && nsec == 5,
        "an earlier modification time of a file with no creation time recorded");
  unlink(early);

  unlink(app);
  unlink(datafile);
  unlink(sealed);
  rmdir(data);
  snprintf(data, sizeof data, "%s/System/Volumes", dir);
  rmdir(data);
  rmdir(sys);
  rmdir(apps);

  unlink(reg);
  unlink(sock);
  unlink(fifo);
  unlink(lnk);
  rmdir(dir);

  if (failures) {
    fprintf(stderr, "xattrtest: %d failed\n", failures);
    return 1;
  }
  printf("xattrtest: all ok\n");
  return 0;
}
