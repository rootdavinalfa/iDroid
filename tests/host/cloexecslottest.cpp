// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the descriptor-slot synchronization around close-on-exec: while
// close_cloexec_guest_slot holds the slot stripe (inside its close hook), a concurrent
// replace_guest_slot must wait; otherwise the replacement would be closed by the sweep.
//   scripts/test-host.sh
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/trap.h"

namespace {
std::atomic<bool> g_in_close_hook{false};
std::atomic<bool> g_release_close_hook{false};
std::atomic<bool> g_replace_started{false};
std::atomic<bool> g_replace_finished{false};

struct CloseArgs {
  int fd;
  int result;
};
struct ReplaceArgs {
  int source;
  int target;
  int result;
};

void* close_worker(void* arg) {
  auto* a = static_cast<CloseArgs*>(arg);
  a->result = idroid::trap::close_cloexec_guest_slot(a->fd);
  return nullptr;
}

void* replace_worker(void* arg) {
  auto* a = static_cast<ReplaceArgs*>(arg);
  g_replace_started.store(true, std::memory_order_release);
  a->result = idroid::trap::replace_guest_slot(a->source, a->target, 0);
  g_replace_finished.store(true, std::memory_order_release);
  return nullptr;
}
}  // namespace

namespace idroid {
void logf(const char*, ...) {}
}
namespace idroid::trap {
bool net_is_internal_fd(int) { return false; }
void net_fd_closed(int) {}
int net_lo_closing(int) { return -1; }
void net_lo_closed(int) {}
}
namespace idroid::fileport {
bool is_internal_fd(int) { return false; }
}
namespace idroid::proc {
bool is_image_fd(int) { return false; }
}
namespace idroid::kevent {
int fd_closed(int fd) {
  (void)fd;
  g_in_close_hook.store(true, std::memory_order_release);
  while (!g_release_close_hook.load(std::memory_order_acquire)) sched_yield();
  return 0;
}
bool is_internal_fd(int) { return false; }
}
namespace idroid::wifi {
bool is_internal_fd(int) { return false; }
}
namespace idroid::gpu {
bool is_internal_fd(int) { return false; }
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char path_a[512], path_b[512];
  if (snprintf(path_a, sizeof path_a, "%s/cloexec-slot-a.XXXXXX", tmp) >= (int)sizeof path_a ||
      snprintf(path_b, sizeof path_b, "%s/cloexec-slot-b.XXXXXX", tmp) >= (int)sizeof path_b)
    return 1;
  int target = mkstemp(path_a);
  int source = mkstemp(path_b);
  if (target < 0 || source < 0) {
    if (target >= 0) close(target);
    if (source >= 0) close(source);
    if (target >= 0) unlink(path_a);
    if (source >= 0) unlink(path_b);
    return 1;
  }
  if (write(target, "AAAA", 4) != 4 || write(source, "BBBB", 4) != 4) return 1;
  if (fcntl(target, F_SETFD, FD_CLOEXEC) != 0) return 1;

  pthread_t close_thread, replace_thread;
  CloseArgs close_args{target, -1};
  ReplaceArgs replace_args{source, target, -1};
  if (pthread_create(&close_thread, nullptr, close_worker, &close_args) != 0) return 1;
  while (!g_in_close_hook.load(std::memory_order_acquire)) sched_yield();

  if (pthread_create(&replace_thread, nullptr, replace_worker, &replace_args) != 0) return 1;
  while (!g_replace_started.load(std::memory_order_acquire)) sched_yield();
  // Let the replacement reach the slot lock. With the stripe held by the close hook it
  // waits; without it, it completes and the close then removes the replacement.
  for (int i = 0; i < 200 && !g_replace_finished.load(std::memory_order_acquire); ++i) usleep(1000);
  g_release_close_hook.store(true, std::memory_order_release);

  if (pthread_join(close_thread, nullptr) != 0 || pthread_join(replace_thread, nullptr) != 0) return 1;
  if (close_args.result != 0 || replace_args.result != target) return 1;

  char data[4] = {0};
  int flags = fcntl(target, F_GETFD);
  bool ok = flags == 0 && pread(target, data, sizeof data, 0) == (ssize_t)sizeof data &&
            !memcmp(data, "BBBB", 4);
  if (flags >= 0) close(target);
  close(source);
  unlink(path_a);
  unlink(path_b);
  if (!ok) {
    fprintf(stderr, "cloexecslottest: descriptor replacement was not preserved\n");
    return 1;
  }
  printf("cloexecslottest: descriptor replacement preserved\n");
  return 0;
}
