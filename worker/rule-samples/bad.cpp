// Intentionally insecure samples used by CI to prove every rule fires.
#include <cstdio>
#include <cstdlib>
#include <cstring>

int main(int argc, char **argv) {
  char buf[8];
  gets(buf);
  strcpy(buf, argv[1]);
  scanf("%s", buf);
  const char *cmd = getenv("CMD");
  system(cmd);
  return 0;
}
