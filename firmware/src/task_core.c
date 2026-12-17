/* SPDX-License-Identifier: MIT */
#include "m1_task.h"

static int overlaps(uintptr_t a,size_t an,uintptr_t b,size_t bn)
{
    if(an==0 || bn==0)return 0;
    if(an>UINTPTR_MAX-a || bn>UINTPTR_MAX-b)return 1;
    return a<b+bn && b<a+an;
}

static int stack_region_valid(const m1_task_kernel *kernel,void *base,size_t bytes)
{
    size_t i;uintptr_t address=(uintptr_t)base;
    if(overlaps(address,bytes,(uintptr_t)kernel,sizeof(*kernel)) ||
       overlaps(address,bytes,(uintptr_t)kernel->tasks,kernel->count*sizeof(*kernel->tasks)) ||
       overlaps(address,bytes,(uintptr_t)kernel->heap,sizeof(*kernel->heap)) ||
       overlaps(address,bytes,kernel->bootstrap_base,kernel->bootstrap_top-kernel->bootstrap_base))return 0;
    for(i=0;i<kernel->count;i++)if(kernel->tasks[i].state!=M1_TASK_UNUSED &&
        overlaps(address,bytes,(uintptr_t)kernel->tasks[i].stack_base,kernel->tasks[i].stack_bytes))return 0;
    return 1;
}

static m1_arm_task_frame *initial_frame(const m1_task *task)
{
    return (m1_arm_task_frame *)((unsigned char *)task->stack_base + task->stack_bytes - M1_FRAME_SIZE);
}

static void prepare_frame(m1_task_kernel *kernel,m1_task *task,uint32_t argument)
{
    m1_arm_task_frame *frame=initial_frame(task);
    unsigned i;
    for(i=0;i<12;i++)frame->r[i]=0;
    frame->context_mode=0;
    frame->user_sp=(uint32_t)((uintptr_t)task->stack_base+task->stack_bytes);
    frame->user_lr=kernel->return_trampoline;
    frame->svc_lr=kernel->return_trampoline;
    frame->restore_r12=0;
    (void)m1_context_seed(frame,task->entry,argument,task->exinf);
    task->switch_state.saved_frame=(uint32_t)(uintptr_t)frame;
}

static int has_unimplemented_resources(const m1_task *task)
{
    return task->wait_resources!=0 || task->held_mutexes!=0 || task->kernel_lock!=0 ||
           task->state==M1_TASK_WAIT || task->state==M1_TASK_WAIT_SUSPENDED;
}

static void dormant(m1_task_kernel *kernel,m1_task *task)
{
    task->state=M1_TASK_DORMANT;
    (void)m1_ready_node_init(&task->ready,task->initial_priority);
    prepare_frame(kernel,task,0);
}

m1_task *m1_task_core_lookup(m1_task_kernel *kernel,uint32_t id)
{
    if(kernel==0 || id==0 || id>kernel->count)return 0;
    return &kernel->tasks[id-1];
}

m1_task *m1_task_core_next(m1_task_kernel *kernel)
{
    m1_ready_node *node=kernel==0?0:m1_ready_peek(&kernel->ready);
    return node==0?0:(m1_task *)((unsigned char *)node - offsetof(m1_task,ready));
}

int m1_task_core_init(m1_task_kernel *kernel,m1_task *tasks,size_t count,m1_heap *heap,uint32_t trampoline)
{
    size_t i;
    if(kernel==0 || tasks==0 || heap==0 || count==0 || count>M1_TASK_LIMIT ||
       trampoline==0 || (trampoline&3)!=0)return M1_TASK_BAD_PARAMETER;
    if(m1_heap_validate(heap)!=0)return M1_TASK_CORRUPT;
    if(overlaps((uintptr_t)kernel,sizeof(*kernel),(uintptr_t)tasks,count*sizeof(*tasks)) ||
       overlaps((uintptr_t)kernel,sizeof(*kernel),(uintptr_t)heap,sizeof(*heap)) ||
       overlaps((uintptr_t)tasks,count*sizeof(*tasks),(uintptr_t)heap,sizeof(*heap)) ||
       overlaps((uintptr_t)kernel,sizeof(*kernel),heap->arena_address,heap->arena_bytes) ||
       overlaps((uintptr_t)tasks,count*sizeof(*tasks),heap->arena_address,heap->arena_bytes))return M1_TASK_BAD_PARAMETER;
    kernel->tasks=tasks;kernel->count=count;kernel->heap=heap;
    kernel->return_trampoline=trampoline;kernel->bootstrap_base=kernel->bootstrap_top=0;
    kernel->free_head=0;kernel->free_tail=(uint32_t)count-1;
    m1_ready_queue_init(&kernel->ready);
    for(i=0;i<count;i++) {
        m1_task *task=&tasks[i];
        task->switch_state.saved_frame=0;task->id=(uint32_t)i+1;task->generation=0;
        task->entry=task->exinf=task->attributes=task->initial_priority=0;
        task->stack_base=0;task->stack_bytes=0;
        task->wait_resources=task->held_mutexes=task->kernel_lock=0;
        task->wait_cookie=0;task->cancel_wait=0;
        task->free_next=i+1<count?(uint32_t)i+1:M1_TASK_FREE_END;
        task->state=M1_TASK_UNUSED;task->owns_stack=0;
        (void)m1_ready_node_init(&task->ready,0);
    }
    return M1_TASK_OK;
}

int m1_task_core_create(m1_task_kernel *kernel,const m1_task_spec *spec)
{
    size_t rounded;
    void *stack;
    m1_task *task;
    int external;
    if(kernel==0 || spec==0)return M1_TASK_BAD_PARAMETER;
    if(m1_heap_validate(kernel->heap)!=0)return M1_TASK_CORRUPT;
    if((spec->attributes&~M1_TASK_ALLOWED_ATTRIBUTES)!=0)return M1_TASK_BAD_ATTRIBUTE;
    if(spec->priority==0 || spec->priority>32 || spec->stack_bytes<M1_TASK_STACK_MIN ||
       spec->stack_bytes>(size_t)INT32_MAX-7 || spec->entry==0 ||
       ((spec->entry&1)==0 && (spec->entry&3)!=0))return M1_TASK_BAD_PARAMETER;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    rounded=(spec->stack_bytes+7)&~(size_t)7;
    external=(spec->attributes&M1_TASK_USER_STACK)!=0;
    if(external && (rounded!=spec->stack_bytes || spec->stack_buffer==0 ||
       ((uintptr_t)spec->stack_buffer&7)!=0 || (uintptr_t)spec->stack_buffer>UINTPTR_MAX-rounded))return M1_TASK_BAD_PARAMETER;
    if(external && !stack_region_valid(kernel,spec->stack_buffer,rounded))return M1_TASK_BAD_PARAMETER;
    if(external && overlaps((uintptr_t)spec->stack_buffer,rounded,kernel->heap->arena_address,kernel->heap->arena_bytes) &&
       m1_heap_allocation_size(kernel->heap,spec->stack_buffer)<rounded)return M1_TASK_BAD_PARAMETER;
    if((kernel->free_head!=M1_TASK_FREE_END && (kernel->free_head>=kernel->count ||
         kernel->tasks[kernel->free_head].state!=M1_TASK_UNUSED)) ||
       (kernel->free_tail!=M1_TASK_FREE_END && kernel->free_tail>=kernel->count) ||
       ((kernel->free_head==M1_TASK_FREE_END)!=(kernel->free_tail==M1_TASK_FREE_END)))return M1_TASK_CORRUPT;
    stack=external?spec->stack_buffer:m1_heap_alloc(kernel->heap,rounded);
    if(stack==0)return M1_TASK_NO_MEMORY;
    if(kernel->free_head==M1_TASK_FREE_END) {
        if(!external && m1_heap_free(kernel->heap,stack)!=0)return M1_TASK_CORRUPT;
        return M1_TASK_NO_SLOT;
    }
    task=&kernel->tasks[kernel->free_head];
    kernel->free_head=task->free_next;
    if(kernel->free_head==M1_TASK_FREE_END)kernel->free_tail=M1_TASK_FREE_END;
    task->free_next=M1_TASK_FREE_END;
    task->entry=spec->entry;task->exinf=spec->exinf;task->attributes=spec->attributes&~UINT32_C(0x300);
    task->initial_priority=spec->priority-1;
    task->stack_base=stack;task->stack_bytes=rounded;task->owns_stack=(uint8_t)!external;
    task->wait_resources=task->held_mutexes=task->kernel_lock=0;
    task->wait_cookie=0;task->cancel_wait=0;
    ++task->generation;if(task->generation==0)++task->generation;
    dormant(kernel,task);
    return (int)task->id;
}

static int nonself(m1_task_kernel *kernel,uint32_t id,const m1_task *current,m1_task **out)
{
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    m1_task *task=m1_task_core_lookup(kernel,id);
    if(task==0)return M1_TASK_BAD_ID;
    if(task==current)return M1_TASK_BAD_STATE;
    if(task->state==M1_TASK_UNUSED)return M1_TASK_NO_TASK;
    if(task->state==M1_TASK_RETIRING)return M1_TASK_BAD_STATE;
    *out=task;return M1_TASK_OK;
}

int m1_task_core_start(m1_task_kernel *kernel,uint32_t id,uint32_t argument,const m1_task *current)
{
    m1_task *task;int status=nonself(kernel,id,current,&task);
    if(status!=0)return status;
    if(task->state!=M1_TASK_DORMANT)return M1_TASK_BAD_STATE;
    if(has_unimplemented_resources(task))return M1_TASK_UNSUPPORTED;
    prepare_frame(kernel,task,argument);
    if(m1_ready_push(&kernel->ready,&task->ready)!=M1_READY_OK)return M1_TASK_CORRUPT;
    task->state=M1_TASK_READY;return M1_TASK_OK;
}

static int delete_task(m1_task_kernel *kernel,m1_task *task)
{
    if(task->owns_stack && m1_heap_free(kernel->heap,task->stack_base)!=0)return M1_TASK_CORRUPT;
    task->stack_base=0;task->stack_bytes=0;task->owns_stack=0;task->switch_state.saved_frame=0;
    task->state=M1_TASK_UNUSED;task->free_next=M1_TASK_FREE_END;
    if(kernel->free_tail==M1_TASK_FREE_END)kernel->free_head=task->id-1;
    else kernel->tasks[kernel->free_tail].free_next=task->id-1;
    kernel->free_tail=task->id-1;
    return M1_TASK_OK;
}

int m1_task_core_delete(m1_task_kernel *kernel,uint32_t id,const m1_task *current)
{
    m1_task *task;int status=nonself(kernel,id,current,&task);
    if(status!=0)return status;
    if(task->state!=M1_TASK_DORMANT)return M1_TASK_BAD_STATE;
    if(has_unimplemented_resources(task))return M1_TASK_UNSUPPORTED;
    return delete_task(kernel,task);
}

int m1_task_core_terminate(m1_task_kernel *kernel,uint32_t id,const m1_task *current)
{
    m1_task *task;int status=nonself(kernel,id,current,&task);
    if(status!=0)return status;
    if(task->state!=M1_TASK_READY && task->state!=M1_TASK_SUSPENDED &&
       task->state!=M1_TASK_WAIT && task->state!=M1_TASK_WAIT_SUSPENDED)return M1_TASK_BAD_STATE;
    if(task->held_mutexes || task->kernel_lock || task->state==M1_TASK_WAIT_SUSPENDED)return M1_TASK_UNSUPPORTED;
    if(task->state==M1_TASK_WAIT && task->cancel_wait==0)return M1_TASK_UNSUPPORTED;
    if(task->state==M1_TASK_WAIT && task->cancel_wait!=0) {
        status=task->cancel_wait(task);if(status!=0)return status;
    }
    if(has_unimplemented_resources(task) && task->state!=M1_TASK_WAIT)return M1_TASK_UNSUPPORTED;
    if(task->wait_resources || task->wait_cookie || task->cancel_wait)return M1_TASK_UNSUPPORTED;
    if(task->state==M1_TASK_READY && m1_ready_remove(&kernel->ready,&task->ready)!=M1_READY_OK)return M1_TASK_CORRUPT;
    dormant(kernel,task);return M1_TASK_OK;
}

int m1_task_core_wait(m1_task_kernel *kernel,m1_task *task)
{
    if(kernel==0 || task==0 || task->state!=M1_TASK_READY)return M1_TASK_BAD_STATE;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    if(m1_ready_remove(&kernel->ready,&task->ready)!=0)return M1_TASK_CORRUPT;
    task->state=M1_TASK_WAIT;return 0;
}

int m1_task_core_wake(m1_task_kernel *kernel,m1_task *task)
{
    if(kernel==0 || task==0 || task->state!=M1_TASK_WAIT)return M1_TASK_BAD_STATE;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    if(m1_ready_push(&kernel->ready,&task->ready)!=0)return M1_TASK_CORRUPT;
    task->state=M1_TASK_READY;return 0;
}

int m1_task_core_rotate(m1_task_kernel *kernel,m1_task *current)
{
    if(kernel==0 || current==0 || current->state!=M1_TASK_READY)return M1_TASK_BAD_CONTEXT;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    if(m1_ready_remove(&kernel->ready,&current->ready)!=M1_READY_OK)return M1_TASK_CORRUPT;
    return m1_ready_push(&kernel->ready,&current->ready)==M1_READY_OK?M1_TASK_OK:M1_TASK_CORRUPT;
}

int m1_task_core_begin_retire(m1_task_kernel *kernel,m1_task *current)
{
    if(kernel==0 || current==0 || current->state!=M1_TASK_READY)return M1_TASK_BAD_CONTEXT;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    if(has_unimplemented_resources(current))return M1_TASK_UNSUPPORTED;
    if(m1_ready_remove(&kernel->ready,&current->ready)!=M1_READY_OK)return M1_TASK_CORRUPT;
    current->state=M1_TASK_RETIRING;return M1_TASK_OK;
}

int m1_task_core_finish_retire(m1_task_kernel *kernel,m1_task *task,int remove)
{
    if(kernel==0 || task==0 || task->state!=M1_TASK_RETIRING)return M1_TASK_BAD_STATE;
    if(m1_task_core_validate(kernel)!=0)return M1_TASK_CORRUPT;
    if(remove)return delete_task(kernel,task);
    dormant(kernel,task);return M1_TASK_OK;
}

int m1_task_core_validate(const m1_task_kernel *kernel)
{
    size_t i,unused=0,ready=0,free_count=0;
    uint32_t index,last=M1_TASK_FREE_END;
    if(kernel==0 || kernel->tasks==0 || kernel->count==0 || kernel->count>M1_TASK_LIMIT ||
       kernel->bootstrap_top<kernel->bootstrap_base ||
       m1_heap_validate(kernel->heap)!=0 || m1_ready_validate(&kernel->ready)!=M1_READY_OK)return M1_TASK_CORRUPT;
    for(i=0;i<kernel->count;i++) {
        const m1_task *task=&kernel->tasks[i];
        if(task->id!=i+1)return M1_TASK_CORRUPT;
        if(task->state!=M1_TASK_UNUSED && task->state!=M1_TASK_READY && task->state!=M1_TASK_WAIT &&
           task->state!=M1_TASK_SUSPENDED && task->state!=M1_TASK_WAIT_SUSPENDED &&
           task->state!=M1_TASK_DORMANT && task->state!=M1_TASK_RETIRING)return M1_TASK_CORRUPT;
        if(task->state==M1_TASK_UNUSED) {
            ++unused;
            if(task->stack_base!=0 || task->stack_bytes!=0 || task->owns_stack || task->switch_state.saved_frame!=0)return M1_TASK_CORRUPT;
        } else if(task->stack_base==0 || task->stack_bytes<M1_TASK_STACK_MIN ||
                  ((uintptr_t)task->stack_base&7) || (task->stack_bytes&7))return M1_TASK_CORRUPT;
        else if((task->owns_stack || overlaps((uintptr_t)task->stack_base,task->stack_bytes,
                  kernel->heap->arena_address,kernel->heap->arena_bytes)) &&
                m1_heap_allocation_size(kernel->heap,task->stack_base)<task->stack_bytes)return M1_TASK_CORRUPT;
        if(task->state==M1_TASK_READY) {
            ++ready;
            if(task->ready.owner!=&kernel->ready || task->ready.priority!=task->initial_priority)return M1_TASK_CORRUPT;
        } else if(task->ready.owner!=0)return M1_TASK_CORRUPT;
    }
    if(ready!=kernel->ready.count)return M1_TASK_CORRUPT;
    for(index=kernel->free_head;index!=M1_TASK_FREE_END;index=kernel->tasks[index].free_next) {
        if(index>=kernel->count || ++free_count>kernel->count || kernel->tasks[index].state!=M1_TASK_UNUSED)return M1_TASK_CORRUPT;
        last=index;
    }
    return free_count==unused && last==kernel->free_tail?M1_TASK_OK:M1_TASK_CORRUPT;
}
