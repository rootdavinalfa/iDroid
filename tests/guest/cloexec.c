// SPDX-License-Identifier: GPL-3.0-or-later

// Close-on-exec flags on kernel-owned descriptors, range-wide CLOEXEC across exec,
// descriptor inheritance across POSIX_SPAWN_SETEXEC, GPU surface RAM descriptor survival,
// spawn redirections after surface allocation, and spawn validation side effects (record
// locks, CHDIR-relative paths and interpreters, FIFOs).
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurfaceRef.h>
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/fileport.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
extern int __pthread_chdir(const char* path);

static const int kLogFdProbe = 1000;
static const int kFileportProbe = 2000;
static const int kCloexecProbe = 42;
static const int kSetexecKeep = 800;

static bool fd_table_small_enough(void) {
  struct rlimit limit;
  assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
  return limit.rlim_cur <= 65536;
}

static void assert_protected_flags(int fd) {
  errno = 0;
  assert(fcntl(fd, F_SETFD, FD_CLOEXEC) == -1 && errno == EBADF);
  errno = 0;
  assert(ioctl(fd, FIOCLEX) == -1 && errno == EBADF);
  errno = 0;
  assert(ioctl(fd, FIONCLEX) == -1 && errno == EBADF);
}

static void check_surface(void) {
  int width = 64, height = 32, bpe = 4, fmt = (int)'BGRA';
  CFNumberRef w = CFNumberCreate(NULL, kCFNumberIntType, &width);
  CFNumberRef h = CFNumberCreate(NULL, kCFNumberIntType, &height);
  CFNumberRef bpen = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
  CFNumberRef fmtn = CFNumberCreate(NULL, kCFNumberIntType, &fmt);
  const void* keys[] = {kIOSurfaceWidth, kIOSurfaceHeight, kIOSurfaceBytesPerElement,
                        kIOSurfacePixelFormat};
  const void* vals[] = {w, h, bpen, fmtn};
  CFDictionaryRef props = CFDictionaryCreate(NULL, keys, vals, 4, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks);
  IOSurfaceRef surface = IOSurfaceCreate(props);
  CFRelease(props);
  CFRelease(w);
  CFRelease(h);
  CFRelease(bpen);
  CFRelease(fmtn);
  assert(surface != NULL);
  assert(IOSurfaceLock(surface, 0, NULL) == 0);
  size_t row = IOSurfaceGetBytesPerRow(surface);
  uint8_t* base = (uint8_t*)IOSurfaceGetBaseAddress(surface);
  assert(base != NULL && row >= (size_t)width * 4);
  memset(base, 0x5a, row * (size_t)height);
  assert(base[0] == 0x5a && base[row * (size_t)height - 1] == 0x5a);
  assert(IOSurfaceUnlock(surface, 0, NULL) == 0);
  CFRelease(surface);
}

static int check_after_range(const char* path) {
  struct stat st;
  assert(fstat(kLogFdProbe, &st) == 0);
  assert(fstat(kFileportProbe, &st) == 0);
  assert_protected_flags(kLogFdProbe);
  assert_protected_flags(kFileportProbe);
  errno = 0;
  assert(fcntl(kCloexecProbe, F_GETFD) == -1 && errno == EBADF);

  int file = open(path, O_RDONLY);
  assert(file >= 0);
  assert(unlink(path) == 0);
  fileport_t port;
  assert(fileport_makeport(file, &port) == 0);
  int copy = fileport_makefd(port);
  assert(copy >= 0);
  char data[4] = {0};
  assert(pread(copy, data, sizeof data, 0) == (ssize_t)sizeof data);
  assert(memcmp(data, "keep", 4) == 0);
  close(copy);
  close(file);
  assert(mach_port_deallocate(mach_task_self(), port) == KERN_SUCCESS);

  // A range-wide CLOEXEC pass in the previous image must not have closed the cached
  // surface RAM descriptor or left it stale for the new image's IOSurface allocation.
  check_surface();
  puts("done");
  return 0;
}

static int open_gpu_event_client(void) {
  io_service_t service = IOServiceGetMatchingService(0, IOServiceMatching("RgfxAccelerator"));
  if (!service) return 0;
  io_connect_t conn = MACH_PORT_NULL;
  kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0x52475345u, &conn);
  IOObjectRelease(service);
  return kr == KERN_SUCCESS && conn ? 1 : -1;
}

static int check_after_setexec(void) {
  struct stat st;
  assert(fstat(kLogFdProbe, &st) == 0);
  assert(fstat(kFileportProbe, &st) == 0);
  assert_protected_flags(kLogFdProbe);
  assert_protected_flags(kFileportProbe);
  assert(fstat(kSetexecKeep, &st) == 0);
  char data[4] = {0};
  assert(pread(kSetexecKeep, data, sizeof data, 0) == (ssize_t)sizeof data);
  assert(memcmp(data, "keep", 4) == 0);
  errno = 0;
  assert(fcntl(kCloexecProbe, F_GETFD) == -1 && errno == EBADF);
  // A range-wide CLOEXEC pass over a cached clientless GPU socket must not have
  // closed it during SETEXEC.
  assert(open_gpu_event_client() >= 0);
  _exit(0);
}

static void setexec_round(const char* program) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(5);
    char path[] = "/tmp/cloexec-setexec.XXXXXX";
    int source = mkstemp(path);
    assert(source >= 0 && unlink(path) == 0);
    assert(write(source, "keep", 4) == 4);
    assert(dup2(source, kSetexecKeep) == kSetexecKeep);
    close(source);
    assert(fcntl(kSetexecKeep, F_SETFD, 0) == 0);
    int devnull = open("/dev/null", O_RDONLY);
    assert(devnull >= 0 && dup2(devnull, kCloexecProbe) == kCloexecProbe);
    close(devnull);
    assert(fcntl(kCloexecProbe, F_SETFD, FD_CLOEXEC) == 0);
    int gpu = open_gpu_event_client();
    assert(gpu >= 0);
    if (gpu > 0) {
      for (int fd = 3; fd < 4096; ++fd) {
        if (fd == kSetexecKeep || fd == kCloexecProbe) continue;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        (void)ioctl(fd, FIOCLEX);
      }
    }
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    char* args[] = {(char*)program, (char*)"setexec-after", NULL};
    pid_t pid = 0;
    int error = posix_spawn(&pid, program, NULL, &attr, args, environ);
    _exit(error ? 2 : 3);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int check_fd_is_dev_null(int fd) {
  struct stat out, expected;
  return fstat(fd, &out) == 0 && S_ISCHR(out.st_mode) && stat("/dev/null", &expected) == 0 &&
                 out.st_rdev == expected.st_rdev
             ? 0
             : 1;
}

static int check_after_kqueue_setexec(void) { return check_fd_is_dev_null(3); }

static void check_kqueue_setexec(const char* program) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(5);
    for (int fd = 3; fd < 64; ++fd) (void)close(fd);
    assert(kqueue() >= 0);
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t fa;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    assert(posix_spawn_file_actions_init(&fa) == 0);
    assert(posix_spawn_file_actions_addopen(&fa, 3, "/dev/null", O_RDONLY, 0) == 0);
    char* args[] = {(char*)program, (char*)"after-kqueue-setexec", NULL};
    pid_t pid = 0;
    int error = posix_spawn(&pid, program, &fa, &attr, args, environ);
    _exit(error ? 2 : 3);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

enum { sys_necp_open = 501, sys_necp_client_action = 502 };

static int check_after_necp_setexec(void) { return check_fd_is_dev_null(4); }

static void check_necp_setexec(const char* program) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(5);
    for (int fd = 3; fd < 64; ++fd) (void)close(fd);
    int nfd = (int)syscall(sys_necp_open, 0);
    assert(nfd >= 0);
    uint8_t params[9] = {250, 4, 0, 0, 0, 0, 0, 0, 0};
    uint8_t id[16] = {0};
    assert(syscall(sys_necp_client_action, nfd, 1, id, 16, params, 9) == 0);
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t fa;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    assert(posix_spawn_file_actions_init(&fa) == 0);
    assert(posix_spawn_file_actions_addopen(&fa, 4, "/dev/null", O_RDONLY, 0) == 0);
    char* args[] = {(char*)program, (char*)"after-necp-setexec", NULL};
    pid_t pid = 0;
    int error = posix_spawn(&pid, program, &fa, &attr, args, environ);
    _exit(error ? 2 : 3);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_kqueue_relocation_failure(void) {
  if (!fd_table_small_enough()) return;
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(30);
    for (int fd = 3; fd < 64; ++fd) (void)close(fd);
    int low1 = open("/dev/null", O_RDONLY);
    int low2 = open("/dev/null", O_RDONLY);
    assert(low1 == 3 && low2 == 4);
    int high = -1;
    for (;;) {
      int fd = open("/dev/null", O_RDONLY);
      if (fd < 0) break;
      if (high < 0 && fd >= 2000) high = fd;
    }
    assert(errno == EMFILE && high >= 0);
    assert(close(low1) == 0 && close(low2) == 0);
    errno = 0;
    assert(kqueue() == -1 && errno == EMFILE);
    int probe = open("/dev/null", O_RDONLY);
    assert(probe == 3);
    assert(close(probe) == 0);
    assert(close(high) == 0);
    int kq = kqueue();
    assert(kq >= 0);
    assert(close(kq) == 0);
    _exit(0);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int check_after_full_table(void) {
  int fd = open("/dev/null", O_RDONLY);
  if (fd < 0) return 1;
  close(fd);
  return 0;
}

static void check_full_table_exec(const char* program) {
  if (!fd_table_small_enough()) return;
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(30);
    while (open("/dev/null", O_RDONLY | O_CLOEXEC) >= 0) {}
    assert(errno == EMFILE);
    char* args[] = {(char*)program, (char*)"after-full-table", NULL};
    execv(program, args);
    _exit(127);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void self_path(const char* argv0, char* out, size_t cap) {
  char raw[PATH_MAX], resolved[PATH_MAX];
  uint32_t size = sizeof raw;
  if (_NSGetExecutablePath(raw, &size) == 0 && realpath(raw, resolved))
    snprintf(out, cap, "%s", resolved);
  else if (realpath(argv0, resolved))
    snprintf(out, cap, "%s", resolved);
  else
    snprintf(out, cap, "%s", argv0);
}

static void write_script_file(const char* path, const char* content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  assert(fd >= 0);
  size_t len = strlen(content);
  assert(write(fd, content, len) == (ssize_t)len);
  assert(close(fd) == 0);
  assert(chmod(path, 0755) == 0);
}

static void assert_record_lock_held(const char* path) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    int fd = open(path, O_RDWR);
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    int held = fd >= 0 && fcntl(fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK;
    if (fd >= 0) close(fd);
    _exit(held ? 0 : 1);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_spawn_record_lock(const char* program) {
  char dir[] = "/tmp/cloexec-lock-XXXXXX";
  assert(mkdtemp(dir) != NULL);
  char script[PATH_MAX], bad[PATH_MAX], interp[PATH_MAX], shebang[PATH_MAX + 16];
  snprintf(script, sizeof script, "%s/locked", dir);
  snprintf(bad, sizeof bad, "%s/bad", dir);
  self_path(program, interp, sizeof interp);
  snprintf(shebang, sizeof shebang, "#!%s\n", interp);
  write_script_file(script, shebang);
  write_script_file(bad, "#!/nonexistent-cloexec-interp\n");

  struct flock wr = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  int fd = open(script, O_RDWR);
  assert(fd >= 0 && fcntl(fd, F_SETLK, &wr) == 0);
  char* args[] = {script, (char*)"locked-script", NULL};
  pid_t pid = 0;
  int error = posix_spawn(&pid, script, NULL, NULL, args, environ);
  assert(error == 0);
  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert_record_lock_held(script);
  close(fd);

  int bfd = open(bad, O_RDWR);
  assert(bfd >= 0 && fcntl(bfd, F_SETLK, &wr) == 0);
  char* bad_args[] = {bad, (char*)"bad-script", NULL};
  pid = 0;
  error = posix_spawn(&pid, bad, NULL, NULL, bad_args, environ);
  assert(error != 0);
  assert_record_lock_held(bad);
  close(bfd);

  unlink(script);
  unlink(bad);
  rmdir(dir);
}

typedef int (*AddChdirFn)(posix_spawn_file_actions_t*, const char*);

static void add_chdir_action(posix_spawn_file_actions_t* fa, const char* dir) {
  AddChdirFn fn = (AddChdirFn)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addchdir");
  if (!fn) fn = (AddChdirFn)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addchdir_np");
  if (fn) {
    assert(fn(fa, dir) == 0);
    return;
  }
  // The iOS SDK hides addchdir; append the same action in XNU's file-actions layout.
  assert(posix_spawn_file_actions_addclose(fa, INT_MAX) == 0);
  uint8_t* obj = (uint8_t*)*fa;
  int count = 0;
  memcpy(&count, obj + 4, sizeof count);
  assert(count > 0);
  uint8_t* act = obj + 8 + (size_t)(count - 1) * 1040;
  memset(act, 0, 1040);
  int type = 5;  // CHDIR
  memcpy(act, &type, sizeof type);
  size_t len = strlen(dir);
  assert(len + 1 <= 1024);
  memcpy(act + 8, dir, len + 1);
}

static void check_chdir_relative_spawn(const char* program) {
  char root[] = "/tmp/cloexec-chdir-XXXXXX";
  assert(mkdtemp(root) != NULL);
  char a[PATH_MAX], b[PATH_MAX], bad[PATH_MAX], good[PATH_MAX], self[PATH_MAX];
  snprintf(a, sizeof a, "%s/a", root);
  snprintf(b, sizeof b, "%s/b", root);
  snprintf(bad, sizeof bad, "%s/prog", a);
  snprintf(good, sizeof good, "%s/prog", b);
  assert(mkdir(a, 0755) == 0 && mkdir(b, 0755) == 0);
  self_path(program, self, sizeof self);
  write_script_file(bad, "#!/nonexistent-cloexec-interp\n");
  assert(symlink(self, good) == 0);

  // A script whose relative interpreter resolves under the CHDIR target, not the
  // parent's original working directory.
  char rel_script[PATH_MAX], rel_interp[PATH_MAX];
  snprintf(rel_script, sizeof rel_script, "%s/rel", b);
  snprintf(rel_interp, sizeof rel_interp, "%s/interp", b);
  assert(symlink(self, rel_interp) == 0);
  write_script_file(rel_script, "#!./interp\n");

  char old_cwd[PATH_MAX];
  assert(getcwd(old_cwd, sizeof old_cwd) != NULL);
  assert(chdir(a) == 0);
  char* args[] = {(char*)"prog", (char*)"chdir-child", NULL};
  pid_t pid = 0;
  int error = posix_spawn(&pid, "prog", NULL, NULL, args, environ);
  assert(error != 0);

  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  add_chdir_action(&fa, b);
  pid = 0;
  error = posix_spawn(&pid, "prog", &fa, NULL, args, environ);
  assert(error == 0);
  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  char* rel_args[] = {(char*)"rel", (char*)"locked-script", NULL};
  pid = 0;
  error = posix_spawn(&pid, "rel", &fa, NULL, rel_args, environ);
  assert(error == 0);
  status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  // The same script spawned by absolute path still resolves its relative interpreter
  // in the child's CHDIR directory.
  pid = 0;
  error = posix_spawn(&pid, rel_script, &fa, NULL, rel_args, environ);
  assert(error == 0);
  status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(posix_spawn_file_actions_destroy(&fa) == 0);

  assert(chdir(old_cwd) == 0);
  unlink(bad);
  unlink(good);
  unlink(rel_script);
  unlink(rel_interp);
  rmdir(a);
  rmdir(b);
  rmdir(root);
}

static void check_setexec_thread_chdir(const char* program) {
  char root[] = "/tmp/cloexec-setexec-cwd-XXXXXX";
  assert(mkdtemp(root) != NULL);
  char a[PATH_MAX], b[PATH_MAX], bad[PATH_MAX], good[PATH_MAX], self[PATH_MAX];
  snprintf(a, sizeof a, "%s/a", root);
  snprintf(b, sizeof b, "%s/b", root);
  snprintf(bad, sizeof bad, "%s/prog", a);
  snprintf(good, sizeof good, "%s/prog", b);
  assert(mkdir(a, 0755) == 0 && mkdir(b, 0755) == 0);
  write_script_file(bad, "#!/nonexistent-cloexec-interp\n");
  self_path(program, self, sizeof self);
  char shebang[PATH_MAX + 16];
  snprintf(shebang, sizeof shebang, "#!%s\n", self);
  write_script_file(good, shebang);

  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(5);
    assert(__pthread_chdir(a) == 0);
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t fa;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    assert(posix_spawn_file_actions_init(&fa) == 0);
    add_chdir_action(&fa, b);
    char* args[] = {(char*)"prog", (char*)"setexec-chdir-child", NULL};
    pid_t pid = 0;
    int error = posix_spawn(&pid, "prog", &fa, &attr, args, environ);
    _exit(error ? 2 : 3);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  unlink(bad);
  unlink(good);
  rmdir(a);
  rmdir(b);
  rmdir(root);
}

static void check_fifo_spawn(void) {
  char root[] = "/tmp/cloexec-fifo-XXXXXX";
  assert(mkdtemp(root) != NULL);
  char fifo[PATH_MAX], script[PATH_MAX], shebang[PATH_MAX + 8];
  snprintf(fifo, sizeof fifo, "%s/fifo", root);
  snprintf(script, sizeof script, "%s/script", root);
  assert(mkfifo(fifo, 0700) == 0 && chmod(fifo, 0755) == 0);
  snprintf(shebang, sizeof shebang, "#!%s\n", fifo);
  write_script_file(script, shebang);

  char* fifo_args[] = {fifo, NULL};
  char* script_args[] = {script, NULL};
  pid_t pid = 0;
  alarm(5);
  int error = posix_spawn(&pid, fifo, NULL, NULL, fifo_args, environ);
  alarm(0);
  assert(error == EACCES);
  alarm(5);
  error = posix_spawn(&pid, script, NULL, NULL, script_args, environ);
  alarm(0);
  assert(error == EACCES);

  unlink(script);
  unlink(fifo);
  rmdir(root);
}

static void check_spawn_redirection(const char* program) {
  char path[] = "/tmp/cloexec-redir.XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0 && write(fd, "open", 4) == 4);
  close(fd);
  int pipefd[2];
  assert(pipe(pipefd) == 0);
  assert(write(pipefd[1], "dup!", 4) == 4);
  int source = fcntl(pipefd[0], F_DUPFD, 30);
  assert(source >= 30);
  close(pipefd[0]);

  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, source, 4) == 0);
  char* dup_args[] = {(char*)program, (char*)"spawn-redir-dup", NULL};
  pid_t pid = 0;
  int error = posix_spawn(&pid, program, &fa, NULL, dup_args, environ);
  assert(error == 0);
  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(posix_spawn_file_actions_destroy(&fa) == 0);

  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_addopen(&fa, 4, path, O_RDONLY, 0) == 0);
  char* open_args[] = {(char*)program, (char*)"spawn-redir-open", NULL};
  pid = 0;
  error = posix_spawn(&pid, program, &fa, NULL, open_args, environ);
  assert(error == 0);
  status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(posix_spawn_file_actions_destroy(&fa) == 0);

  close(source);
  close(pipefd[1]);
  unlink(path);
}

int main(int argc, char** argv) {
  if (argc == 3 && !strcmp(argv[1], "after-range")) return check_after_range(argv[2]);
  if (argc == 2 && !strcmp(argv[1], "after-full-table")) return check_after_full_table();
  if (argc == 2 && !strcmp(argv[1], "after-kqueue-setexec")) return check_after_kqueue_setexec();
  if (argc == 2 && !strcmp(argv[1], "after-necp-setexec")) return check_after_necp_setexec();
  if (argc == 2 && !strcmp(argv[1], "setexec-after")) return check_after_setexec();
  if ((argc == 2 || argc == 3) && !strcmp(argv[argc - 1], "setexec-chdir-child")) return 0;
  if (argc == 3 && !strcmp(argv[2], "locked-script")) return 0;
  if (argc == 2 && !strcmp(argv[1], "chdir-child")) return 0;
  if (argc == 2 && !strcmp(argv[1], "spawn-redir-dup")) {
    char data[4] = {0};
    return read(4, data, sizeof data) == (ssize_t)sizeof data && !memcmp(data, "dup!", 4) ? 0 : 1;
  }
  if (argc == 2 && !strcmp(argv[1], "spawn-redir-open")) {
    char data[4] = {0};
    return read(4, data, sizeof data) == (ssize_t)sizeof data && !memcmp(data, "open", 4) ? 0 : 1;
  }

  assert_protected_flags(kLogFdProbe);
  assert_protected_flags(kFileportProbe);
  check_fifo_spawn();
  check_full_table_exec(argv[0]);
  check_kqueue_relocation_failure();
  check_kqueue_setexec(argv[0]);
  check_necp_setexec(argv[0]);
  setexec_round(argv[0]);
  check_spawn_record_lock(argv[0]);
  check_chdir_relative_spawn(argv[0]);
  check_setexec_thread_chdir(argv[0]);

  assert(fcntl(kCloexecProbe, F_GETFD) == -1 && errno == EBADF);
  int devnull = open("/dev/null", O_RDONLY);
  assert(devnull >= 0 && dup2(devnull, kCloexecProbe) == kCloexecProbe);
  close(devnull);
  assert(fcntl(kCloexecProbe, F_SETFD, FD_CLOEXEC) == 0);

  char path[] = "/tmp/cloexec.XXXXXX";
  int file = mkstemp(path);
  assert(file >= 0 && write(file, "keep", 4) == 4);
  close(file);

  // Initialise the persistent surface RAM descriptor (where a GPU host exists) before
  // the range-wide CLOEXEC pass and verify surface allocation in the new image.
  check_surface();
  check_spawn_redirection(argv[0]);

  for (int fd = 3; fd < 4096; ++fd) {
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)ioctl(fd, FIOCLEX);
  }

  char* args[] = {argv[0], (char*)"after-range", path, NULL};
  execv(argv[0], args);
  _exit(127);
}
