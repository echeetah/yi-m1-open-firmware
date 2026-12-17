/* SPDX-License-Identifier: MIT
 * Executable synthetic C tasks, not camera application or hardware boot code.
 */
#include "m1_task.h"
#include "m1_irq.h"
#define ARENA ((void*)UINT32_C(0xc1600000))
#define ARENA_BYTES UINT32_C(0x80000)
#define BOOT ((void*)UINT32_C(0xc16c0000))
#define BOOT_BYTES 8192u
#define EXTERNAL_C ((void*)UINT32_C(0xc16e0000))
#define EXTERNAL_D ((void*)UINT32_C(0xc16f0000))
m1_task_kernel test_kernel;
m1_task test_tasks[6];
m1_heap test_heap;
m1_heap_stats test_stats;
volatile uint32_t test_log[64],test_log_count,test_failure,test_b_runs;
volatile uint32_t test_irq_enabled,test_irq_start_calls,test_high_id;
const uint32_t test_layout[]={sizeof(m1_task),offsetof(m1_task,stack_base),offsetof(m1_task,stack_bytes),
 offsetof(m1_task,state),offsetof(m1_task,owns_stack),offsetof(m1_task,id),offsetof(m1_task,generation),
 sizeof(m1_task_kernel),offsetof(m1_task_kernel,bootstrap_base),offsetof(m1_task_kernel,bootstrap_top)};
extern _Noreturn void test_task_done(void);
extern void test_task_b(uint32_t,uint32_t);
_Noreturn void test_fail(uint32_t code){test_failure=code;test_task_done();}
void test_record(uint32_t event){if(test_log_count>=64)test_fail(1);test_log[test_log_count++]=event;}
void test_require(int condition,uint32_t code){if(!condition)test_fail(code);}

static void high_task(uint32_t argument,uint32_t info)
{
 test_require(argument==0x3333 && info==0xd5,30);test_record(30);
 /* Normal C return must reach the runtime exit trampoline. */
}
void test_irq_start(uint32_t index,uint32_t *status)
{
 test_require(index==4 && (*status&0x1f)==0x13 && m1_irq_depth==1,25);
 test_require(m1_task_terminate(1)==M1_TASK_BAD_CONTEXT,26);
 test_record(25);++test_irq_start_calls;
 test_require(m1_task_start(test_high_id,0x3333)==0,27);
}
static void task_a(uint32_t argument,uint32_t info)
{
 m1_task_spec spec={0,(uint32_t)(uintptr_t)high_task,0xd5,1,8192,0};
 test_require(argument==0x1111 && info==0xa1,10);test_record(10);
 test_require(m1_task_yield()==0,11);test_record(11);
 test_high_id=(uint32_t)m1_task_create(&spec);test_require(test_high_id==5,12);
 if(test_irq_enabled){
  __asm__ volatile(".global test_task_irq_window\ntest_task_irq_window:\nnop" ::: "memory");
 }else test_require(m1_task_start(test_high_id,0x3333)==0,13);
 test_record(12);test_require(test_tasks[4].state==M1_TASK_DORMANT,14);
 test_require(m1_task_delete(test_high_id)==0,15);
 test_require(m1_task_terminate(2)==0,16);test_record(13);
 test_require(m1_task_start(2,0x4444)==0,17);test_record(14);
 m1_task_exit_delete();
}
static void task_c(uint32_t argument,uint32_t info)
{
 test_require(argument==0x5555 && info==0xc3,40);test_record(40);
 test_require(test_tasks[0].state==M1_TASK_UNUSED && test_tasks[0].stack_base==0,41);
 test_require(test_tasks[1].state==M1_TASK_DORMANT && test_b_runs==2,42);
 test_require(m1_task_core_validate(&test_kernel)==0,43);
 test_require(m1_heap_get_stats(&test_heap,&test_stats)==0 && test_stats.allocated_blocks==1,44);
 test_require(m1_task_delete(2)==0,45);
 test_record(41);m1_task_exit_delete();
}
static void inspector(uint32_t argument,uint32_t info)
{
 unsigned i;
 test_require(argument==0x6666 && info==0xe4,50);test_record(50);
 test_require(m1_task_core_validate(&test_kernel)==0,51);
 for(i=0;i<6;i++)if(i!=3)test_require(test_tasks[i].state==M1_TASK_UNUSED && test_tasks[i].stack_base==0,52+i);
 test_require(test_tasks[3].state==M1_TASK_READY && !test_tasks[3].owns_stack,59);
 test_require(m1_heap_get_stats(&test_heap,&test_stats)==0 && test_stats.allocated_blocks==0 &&
              test_stats.free_blocks==1 && test_stats.total_free_bytes==test_stats.capacity_bytes,60);
 test_require(test_irq_start_calls==test_irq_enabled,61);
 test_task_done();
}
_Noreturn void test_task_boot(void)
{
 m1_task_spec spec={0,(uint32_t)(uintptr_t)task_a,0xa1,2,8192,0};
 m1_irq_binding binding={1,(uint32_t)(uintptr_t)test_irq_start};
 test_require(m1_heap_init(&test_heap,ARENA,ARENA_BYTES)==0,2);
 test_require(m1_task_runtime_init(&test_kernel,test_tasks,6,&test_heap,BOOT,BOOT_BYTES)==0,3);
 test_require(m1_task_create(&spec)==1,4);
 /* Reinit must preserve this live allocation and reject reset of ownership. */
 test_require(m1_task_runtime_init(&test_kernel,test_tasks,6,&test_heap,BOOT,BOOT_BYTES)==M1_TASK_BAD_CONTEXT,5);
 spec.entry=(uint32_t)(uintptr_t)test_task_b;spec.exinf=0xb2;
 test_require(m1_task_create(&spec)==2,6);
 spec.entry=(uint32_t)(uintptr_t)task_c;spec.exinf=0xc3;spec.priority=3;spec.attributes=M1_TASK_USER_STACK;spec.stack_buffer=EXTERNAL_C;
 test_require(m1_task_create(&spec)==3,7);
 spec.entry=(uint32_t)(uintptr_t)inspector;spec.exinf=0xe4;spec.priority=4;spec.stack_buffer=EXTERNAL_D;
 test_require(m1_task_create(&spec)==4,8);
 test_require(m1_task_start(1,0x1111)==0 && m1_task_start(2,0x2222)==0 &&
              m1_task_start(3,0x5555)==0 && m1_task_start(4,0x6666)==0,9);
 test_require(m1_irq_bind(4,&binding)==0,62);
 m1_task_run();
}
_Noreturn void m1_kernel_entry(void){test_task_boot();}
