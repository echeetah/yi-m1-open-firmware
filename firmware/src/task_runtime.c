/* SPDX-License-Identifier: MIT
 * Single-core privileged SVC task runtime. Hardware/vector setup is external.
 */
#include "m1_task.h"
#include "m1_irq.h"
#include "m1_runtime_internal.h"

m1_task_kernel *m1_task_active_kernel;
volatile int m1_task_fault_code;
extern _Noreturn void m1_task_bootstrap_retire(uint32_t top,m1_task *task,uint32_t remove);

static _Noreturn void fail(int code)
{
    m1_task_fault_code=code;
    for(;;)__asm__ volatile("" ::: "memory");
}

static uint32_t control(void)
{
    uint32_t value;
    __asm__ volatile("mrs %0,cpsr" : "=r"(value));
    return value;
}

static m1_task *current_task(void)
{
    m1_task_kernel *kernel=m1_task_active_kernel;
    size_t i;
    if(kernel==0)return 0;
    for(i=0;i<kernel->count;i++)if(m1_dispatch_current==&kernel->tasks[i].switch_state)return &kernel->tasks[i];
    return 0;
}

static void publish(void)
{
    m1_task *next=m1_task_core_next(m1_task_active_kernel);
    m1_dispatch_next=next==0?0:&next->switch_state;
}

static int task_context(void)
{
    return (control()&0x3f)==0x13 && m1_irq_depth==0;
}

static void leave(uint32_t previous)
{
    publish();
    if((previous&0xc0)==0 && task_context() && m1_dispatch_disabled==0 &&
       m1_dispatch_current!=0 && m1_dispatch_current!=m1_dispatch_next) {
        if(current_task()==0)fail(M1_TASK_CORRUPT);
        m1_dispatch();
    }
    m1_irq_restore_masks(previous);
}

m1_task *m1_runtime_current(void){return current_task();}
int m1_runtime_task_context(void){return task_context();}
void m1_runtime_leave(uint32_t previous){leave(previous);}

static int overlaps(uintptr_t a,size_t an,uintptr_t b,size_t bn)
{
    if(an>UINTPTR_MAX-a || bn>UINTPTR_MAX-b)return 1;
    return a<b+bn && b<a+an;
}

int m1_task_runtime_init(m1_task_kernel *kernel,m1_task *tasks,size_t count,m1_heap *heap,void *bootstrap,size_t bytes)
{
    uintptr_t base=(uintptr_t)bootstrap;
    int status;
    if(!task_context() || (control()&0xc0)!=0xc0 || m1_dispatch_current!=0 || m1_task_active_kernel!=0)return M1_TASK_BAD_CONTEXT;
    if(kernel==0 || tasks==0 || heap==0 || bootstrap==0 || bytes<1024 || (base&7)!=0 || (bytes&7)!=0 ||
       bytes>UINTPTR_MAX-base || count==0 || count>M1_TASK_LIMIT)return M1_TASK_BAD_PARAMETER;
    if(m1_heap_validate(heap)!=0)return M1_TASK_CORRUPT;
    if(overlaps(base,bytes,heap->arena_address,heap->arena_bytes) ||
       overlaps(base,bytes,(uintptr_t)heap,sizeof(*heap)) ||
       overlaps(base,bytes,(uintptr_t)kernel,sizeof(*kernel)) ||
       overlaps(base,bytes,(uintptr_t)tasks,count*sizeof(*tasks)))return M1_TASK_BAD_PARAMETER;
    status=m1_task_core_init(kernel,tasks,count,heap,(uint32_t)(uintptr_t)m1_task_return_trampoline);
    if(status!=0)return status;
    kernel->bootstrap_base=base;kernel->bootstrap_top=base+bytes;
    m1_task_active_kernel=kernel;m1_task_fault_code=0;
    m1_dispatch_disabled=1;m1_dispatch_current=0;m1_dispatch_next=0;m1_dispatch_context_mode=0;
    return M1_TASK_OK;
}

int m1_task_create(const m1_task_spec *spec)
{
    uint32_t previous=m1_irq_save();int status;
    status=m1_task_active_kernel==0?M1_TASK_BAD_CONTEXT:m1_task_core_create(m1_task_active_kernel,spec);
    if(m1_task_active_kernel!=0)leave(previous);else m1_irq_restore_masks(previous);
    return status;
}

int m1_task_start(uint32_t id,uint32_t argument)
{
    uint32_t previous=m1_irq_save();int status;
    status=m1_task_active_kernel==0?M1_TASK_BAD_CONTEXT:m1_task_core_start(m1_task_active_kernel,id,argument,current_task());
    if(m1_task_active_kernel!=0)leave(previous);else m1_irq_restore_masks(previous);
    return status;
}

int m1_task_delete(uint32_t id)
{
    uint32_t previous=m1_irq_save();int status;
    status=m1_task_active_kernel==0?M1_TASK_BAD_CONTEXT:m1_task_core_delete(m1_task_active_kernel,id,current_task());
    if(m1_task_active_kernel!=0)leave(previous);else m1_irq_restore_masks(previous);
    return status;
}

int m1_task_terminate(uint32_t id)
{
    uint32_t previous=m1_irq_save();int status;
    if(m1_task_active_kernel==0 || !task_context())status=M1_TASK_BAD_CONTEXT;
    else status=m1_task_core_terminate(m1_task_active_kernel,id,current_task());
    if(m1_task_active_kernel!=0)leave(previous);else m1_irq_restore_masks(previous);
    return status;
}

int m1_task_yield(void)
{
    uint32_t previous=m1_irq_save();int status;
    if(m1_task_active_kernel==0 || !task_context() || (previous&0xc0)!=0 || m1_dispatch_disabled!=0)
        status=M1_TASK_BAD_CONTEXT;
    else status=m1_task_core_rotate(m1_task_active_kernel,current_task());
    if(m1_task_active_kernel!=0)leave(previous);else m1_irq_restore_masks(previous);
    return status;
}

_Noreturn void m1_task_run(void)
{
    if(m1_task_active_kernel==0 || !task_context() || (control()&0xc0)!=0xc0 || m1_dispatch_current!=0)
        fail(M1_TASK_BAD_CONTEXT);
    publish();
    m1_dispatch_start((uint32_t)m1_task_active_kernel->bootstrap_top);
}

static _Noreturn void exit_common(uint32_t remove)
{
    m1_task *task;int status;
    (void)m1_irq_save();
    task=current_task();
    if(m1_task_active_kernel==0 || !task_context() || task==0)fail(M1_TASK_BAD_CONTEXT);
    m1_dispatch_disabled=1;
    status=m1_task_core_begin_retire(m1_task_active_kernel,task);
    if(status!=0)fail(status);
    publish();
    m1_task_bootstrap_retire((uint32_t)m1_task_active_kernel->bootstrap_top,task,remove);
}

_Noreturn void m1_task_exit(void) { exit_common(0); }
_Noreturn void m1_task_exit_delete(void) { exit_common(1); }

/* Called only after assembly has physically discarded the dying task stack. */
_Noreturn void m1_task_finish_retirement(m1_task *task,uint32_t remove)
{
    uintptr_t sp;
    int status;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    if(m1_task_active_kernel==0 || sp<m1_task_active_kernel->bootstrap_base ||
       sp>=m1_task_active_kernel->bootstrap_top || !task_context() || (control()&0xc0)!=0xc0 ||
       m1_dispatch_disabled!=1 || task!=current_task())fail(M1_TASK_CORRUPT);
    m1_dispatch_current=0;
    status=m1_task_core_finish_retire(m1_task_active_kernel,task,remove!=0);
    if(status!=0)fail(status);
    publish();
    m1_dispatch_start((uint32_t)m1_task_active_kernel->bootstrap_top);
}
