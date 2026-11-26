// Intentionally buggy sample used by CI to prove cppcheck is wired in.
int main() {
  int a[5];
  a[10] = 1;
  return 0;
}
