#include "cpucycles.h"

#if defined(__XTENSA__) || defined(__riscv)
#include "esp_cpu.h"
#endif

long long cpucycles(void)
{
#if defined(__XTENSA__) || defined(__riscv)
  return (long long)esp_cpu_get_cycle_count();
#elif defined(__x86_64__) || defined(__i386__)
  unsigned int lo;
  unsigned int hi;
  __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
  return ((long long)hi << 32) | lo;
#else
  return 0;
#endif
}
