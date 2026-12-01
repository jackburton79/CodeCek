// Intentionally buggy sample used by CI to prove worker/cppcheck-rules/haiku.cfg loads and applies.
// Self-contained: declares the few Haiku types and functions it uses instead of including the
// Haiku headers, which are not available on the CI machine.
typedef int status_t;
typedef int sem_id;
typedef int area_id;
typedef unsigned long size_t;

extern "C" {
status_t user_memcpy(void* to, const void* from, size_t size);
sem_id create_sem(int count, const char* name);
status_t delete_sem(sem_id id);
area_id create_area(const char* name, void** address, unsigned int addressSpec, size_t size,
                    unsigned int lock, unsigned int protection);
status_t delete_area(area_id id);
int open(const char* path, int flags, ...);
int close(int fd);
void kprintf(const char* format, ...);
}

struct args {
  int value;
};

// ignoredReturnValue: the copy may fail, and then `local` is used uninitialized
int copy_from_user(const args* user) {
  args local;
  user_memcpy(&local, user, sizeof(local));
  return local.value;
}

// resourceLeak: the semaphore is not deleted on the early return. The only leak in this file:
// CI checks that it is reported, and that the three functions below are not.
int leak_sem(bool fail) {
  sem_id leaked = create_sem(0, "sample");
  if (fail)
    return -1;
  delete_sem(leaked);
  return 0;
}

// No leak: when create_area fails (negative result) there is nothing to delete. B_OK is not
// declared here on purpose: haiku.cfg defines it, as the Haiku headers are not read either.
status_t no_leak_area(bool fail) {
  void* address;
  area_id area = create_area("sample", &address, 0, 4096, 0, 0);
  if (area < B_OK)
    return area;
  if (fail) {
    delete_area(area);
    return -1;
  }
  delete_area(area);
  return B_OK;
}

// No leak: same with open() (from posix.cfg) checked against B_OK
int no_leak_open(const char* path) {
  int fd = open(path, 0);
  if (fd < B_OK)
    return -1;
  close(fd);
  return 0;
}

// No leak: the check against the literal 0, which cppcheck always recognized
int no_leak_sem() {
  sem_id sem = create_sem(0, "sample");
  if (sem < 0)
    return sem;
  delete_sem(sem);
  return 0;
}

// invalidPrintfArgType: %s with an int
void log_count(int count) {
  kprintf("count: %s\n", count);
}
