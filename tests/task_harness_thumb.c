/* SPDX-License-Identifier: MIT */
#include "m1_task.h"
extern volatile uint32_t test_b_runs;
extern void test_record(uint32_t);
extern void test_require(int,uint32_t);
extern _Noreturn void test_fail(uint32_t);
void test_task_b(uint32_t argument,uint32_t info)
{
 ++test_b_runs;test_require(info==0xb2,20);
 if(test_b_runs==1){
  test_require(argument==0x2222,21);test_record(20);
  (void)m1_task_yield();
  /* A terminates/restarts B. This old continuation must never execute. */
  test_fail(999);
 }
 test_require(test_b_runs==2 && argument==0x4444,22);test_record(21);
}
