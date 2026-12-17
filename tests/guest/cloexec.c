// SPDX-License-Identifier: GPL-3.0-or-later

// Close-on-exec flags on kernel-owned descriptors, range-wide CLOEXEC across exec, and
// concurrent descriptor replacement during POSIX_SPAWN_SETEXEC.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fileport.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

extern char** environ;

static const int kLogFdProbe = 1000;
static const int kFileportProbe = 2000;
static const int kCloexecProbe = 42;
static const int kRaceTarget = 800;

static void assert_protected_flags(int fd) {
  errno = 0;
  assert(fcntl(fd, F_SETFD, FD_CLOEXEC) == -1 && errno == EBADF);
  errno = 0;
  assert(ioctl(fd, FIOCLEX) == -1 && errno == EBADF);
  errno = 0;
  assert(ioctl(fd, FIONCLEX) == -1 && errno == EBADF);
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
  puts("done");
  return 0;
}

struct Race {
  int source;
  int target;
  int delay;
  atomic_int ready;
  atomic_int start;
};

static void* replace_target(void* arg) {
  struct Race* r = arg;
  atomic_store_explicit(&r->ready, 1, memory_order_release);
  while (!atomic_load_explicit(&r->start, memory_order_acquire)) {
  }
  for (volatile int i = 0; i < r->delay; ++i) {
  }
  assert(dup2(r->source, r->target) == r->target);
  for (;;) pause();
  return NULL;
}

static int check_after_race(void) {
  struct stat st;
  assert(fstat(kRaceTarget, &st) == 0);
  char data[4] = {0};
  assert(pread(kRaceTarget, data, sizeof data, 0) == (ssize_t)sizeof data);
  assert(memcmp(data, "keep", 4) == 0);
  _exit(0);
}

static void race_round(const char* program, int delay) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    alarm(5);
    char path[] = "/tmp/cloexec-race.XXXXXX";
    int source = mkstemp(path);
    assert(source >= 0 && unlink(path) == 0);
    assert(write(source, "keep", 4) == 4);
    int devnull = open("/dev/null", O_RDONLY);
    assert(devnull >= 0 && dup2(source, kRaceTarget) == kRaceTarget);
    close(devnull);
    assert(fcntl(kRaceTarget, F_SETFD, FD_CLOEXEC) == 0);
    // Many lower close-on-exec slots make the exec sweep take long enough for the
    // worker to replace kRaceTarget before the sweep closes it.
    for (int i = 0; i < 400; ++i) {
      int fd = open("/dev/null", O_RDONLY);
      assert(fd >= 0);
      assert(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
    }
    struct Race race = {source, kRaceTarget, delay, 0, 0};
    pthread_t thread;
    assert(pthread_create(&thread, NULL, replace_target, &race) == 0);
    while (!atomic_load_explicit(&race.ready, memory_order_acquire)) {
    }
    atomic_store_explicit(&race.start, 1, memory_order_release);
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    char* args[] = {(char*)program, (char*)"race-after", NULL};
    pid_t pid = 0;
    int error = posix_spawn(&pid, program, NULL, &attr, args, environ);
    _exit(error ? 2 : 3);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char** argv) {
  if (argc == 3 && !strcmp(argv[1], "after-range")) return check_after_range(argv[2]);
  if (argc == 2 && !strcmp(argv[1], "race-after")) return check_after_race();

  assert_protected_flags(kLogFdProbe);
  assert_protected_flags(kFileportProbe);

  const int delays[] = {0, 20, 60, 150, 400, 900, 2000, 5000, 12000, 30000, 100000, 200000, 300000};
  for (size_t i = 0; i < sizeof delays / sizeof delays[0]; ++i) race_round(argv[0], delays[i]);

  assert(fcntl(kCloexecProbe, F_GETFD) == -1 && errno == EBADF);
  int devnull = open("/dev/null", O_RDONLY);
  assert(devnull >= 0 && dup2(devnull, kCloexecProbe) == kCloexecProbe);
  close(devnull);
  assert(fcntl(kCloexecProbe, F_SETFD, FD_CLOEXEC) == 0);

  char path[] = "/tmp/cloexec.XXXXXX";
  int file = mkstemp(path);
  assert(file >= 0 && write(file, "keep", 4) == 4);
  close(file);

  for (int fd = 3; fd < 4096; ++fd) {
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)ioctl(fd, FIOCLEX);
  }

  char* args[] = {argv[0], (char*)"after-range", path, NULL};
  execv(argv[0], args);
  _exit(127);
}
