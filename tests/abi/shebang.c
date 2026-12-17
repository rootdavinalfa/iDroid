// SPDX-License-Identifier: GPL-3.0-or-later

// execve of #! scripts: the kernel starts the interpreter with the script path and the
// caller's arguments, passing at most one optional argument from the #! line.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static const char* g_script;
static char* g_argv[4];

static void run_child(void) {
  execv(g_script, g_argv);
  _exit(127);
}

static int write_script(const char* path, const char* text) {
  int fd = open(path, O_WRONLY | O_TRUNC, 0755);
  if (fd < 0) return -1;
  ssize_t n = (ssize_t)strlen(text);
  ssize_t w = write(fd, text, n);
  close(fd);
  return w == n && chmod(path, 0755) == 0 ? 0 : -1;
}

int main(void) {
  char path[] = "/tmp/abi-shebang-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) {
    REC("script file", "errno=%d", errno);
    ABI_END();
    return 0;
  }
  close(fd);

  if (write_script(path, "#!/bin/sh\nexit 7\n") != 0) {
    REC("write script", "failed");
    unlink(path);
    ABI_END();
    return 0;
  }
  g_script = path;
  g_argv[0] = path;
  g_argv[1] = NULL;
  abi_child("shebang exit", run_child);

  if (write_script(path, "#!/bin/sh\n[ \"$1\" = one ] && [ \"$2\" = two ] && exit 9\nexit 3\n") != 0) {
    REC("write args script", "failed");
  } else {
    g_argv[0] = path;
    g_argv[1] = "one";
    g_argv[2] = "two";
    g_argv[3] = NULL;
    abi_child("shebang arguments", run_child);
  }

  if (write_script(path, "#!/bin/sh -e\n[ \"$1\" = one ] && exit 11\nexit 3\n") != 0) {
    REC("write -e script", "failed");
  } else {
    g_argv[0] = path;
    g_argv[1] = "one";
    g_argv[2] = NULL;
    abi_child("shebang optional argument", run_child);
  }

  unlink(path);
  ABI_END();
  return 0;
}
