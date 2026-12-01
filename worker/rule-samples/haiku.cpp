// Intentionally buggy sample used by CI to prove worker/cppcheck-rules/haiku.cfg loads and applies.
// Self-contained: declares the few Haiku types and functions it uses instead of including the
// Haiku headers, which are not available on the CI machine.
typedef int status_t;
typedef int sem_id;
typedef unsigned long size_t;

extern "C" {
status_t user_memcpy(void* to, const void* from, size_t size);
sem_id create_sem(int count, const char* name);
status_t delete_sem(sem_id id);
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

// resourceLeak: the semaphore is not deleted on the early return
int leak_sem(bool fail) {
  sem_id sem = create_sem(0, "sample");
  if (fail)
    return -1;
  delete_sem(sem);
  return 0;
}

// invalidPrintfArgType: %s with an int
void log_count(int count) {
  kprintf("count: %s\n", count);
}
