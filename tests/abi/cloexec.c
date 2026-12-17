// SPDX-License-Identifier: GPL-3.0-or-later

// execve and posix_spawn close descriptors marked FD_CLOEXEC and keep the rest.
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi.h"

extern char** environ;

static const char* g_self;
static int g_probe_fd;

static void run_exec_child(void) {
  char fdarg[16];
  snprintf(fdarg, sizeof fdarg, "%d", g_probe_fd);
  char* av[] = {(char*)g_self, (char*)"-probe", fdarg, NULL};
  execv(g_self, av);
  _exit(127);
}

static void wait_spawned(const char* key, pid_t pid, int spawned) {
  if (spawned != 0) {
    REC(key, "spawn error=%d", spawned);
    return;
  }
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) {
    REC(key, "wait failed");
  } else if (WIFEXITED(status)) {
    REC(key, "exit %d", WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    REC(key, "signal %d", WTERMSIG(status));
  } else {
    REC(key, "other status %#x", status);
  }
}

int main(int argc, char** argv) {
  if (argc == 3 && !strcmp(argv[1], "-probe")) {
    const int fd = atoi(argv[2]);
    errno = 0;
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) _exit(errno == EBADF ? 40 : 43);
    _exit((flags & FD_CLOEXEC) ? 42 : 41);
  }
  g_self = argv[0];

  // F_SETFD(FD_CLOEXEC) on an existing descriptor.
  int nullfd = open("/dev/null", O_RDONLY);
  int fd = fcntl(nullfd, F_DUPFD, 50);
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  g_probe_fd = fd;
  abi_child("F_SETFD cloexec", run_exec_child);
  close(fd);

  // A descriptor without FD_CLOEXEC survives exec.
  fd = fcntl(nullfd, F_DUPFD, 50);
  g_probe_fd = fd;
  abi_child("inherited fd", run_exec_child);
  close(fd);
  close(nullfd);

  // F_DUPFD_CLOEXEC, including from pipe2(O_CLOEXEC).
  int p[2];
  if (pipe2(p, O_CLOEXEC) == 0) {
    fd = fcntl(p[0], F_DUPFD_CLOEXEC, 50);
    if (fd >= 0) {
      g_probe_fd = fd;
      abi_child("F_DUPFD_CLOEXEC", run_exec_child);
      close(fd);
    }
    close(p[0]);
    close(p[1]);
  }

  // The same through posix_spawn.
  fd = fcntl(open("/dev/null", O_RDONLY), F_DUPFD, 50);
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  char fdarg[16];
  snprintf(fdarg, sizeof fdarg, "%d", fd);
  char* child_argv[] = {(char*)g_self, (char*)"-probe", fdarg, NULL};
  pid_t pid = 0;
  int spawned = posix_spawn(&pid, g_self, NULL, NULL, child_argv, environ);
  wait_spawned("posix_spawn closes cloexec", pid, spawned);
  close(fd);

  fd = fcntl(open("/dev/null", O_RDONLY), F_DUPFD, 50);
  snprintf(fdarg, sizeof fdarg, "%d", fd);
  char* child_argv2[] = {(char*)g_self, (char*)"-probe", fdarg, NULL};
  pid = 0;
  spawned = posix_spawn(&pid, g_self, NULL, NULL, child_argv2, environ);
  wait_spawned("posix_spawn keeps inherited", pid, spawned);
  close(fd);

  ABI_END();
  return 0;
}
