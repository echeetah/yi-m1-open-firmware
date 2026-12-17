/* SPDX-License-Identifier: MIT */
#ifndef M1_TASK_H
#define M1_TASK_H
#include "m1_context.h"
#include "m1_dispatch.h"
#include "m1_ready_queue.h"
#include "m1_heap.h"

#define M1_TASK_LIMIT 500u
#define M1_TASK_USER_STACK UINT32_C(0x20)
#define M1_TASK_ALLOWED_ATTRIBUTES UINT32_C(0x321)
#define M1_TASK_STACK_MIN 256u
#define M1_TASK_FREE_END UINT32_MAX
enum { M1_TASK_UNUSED=0, M1_TASK_READY=1, M1_TASK_WAIT=2,
       M1_TASK_SUSPENDED=4, M1_TASK_WAIT_SUSPENDED=6, M1_TASK_DORMANT=8,
       M1_TASK_RETIRING=128 };
enum { M1_TASK_OK=0, M1_TASK_BAD_ATTRIBUTE=-11, M1_TASK_BAD_PARAMETER=-17,
       M1_TASK_BAD_ID=-18, M1_TASK_BAD_CONTEXT=-25, M1_TASK_NO_MEMORY=-33,
       M1_TASK_NO_SLOT=-34, M1_TASK_BAD_STATE=-41, M1_TASK_NO_TASK=-42,
       M1_TASK_UNSUPPORTED=-49, M1_TASK_CORRUPT=-50 };

/* Own structures/ABI, not the vendor TCB or packet. Current remains in READY
 * queue. State RETIRING reserves an ID and stack until bootstrap cleanup.
 */
typedef struct m1_task {
    m1_switch_task switch_state; /* offset0: dispatcher only knows this field */
    m1_ready_node ready;
    uint32_t id, generation, entry, exinf, attributes, initial_priority;
    void *stack_base;
    size_t stack_bytes;
    uint32_t free_next;
    uint32_t wait_resources, held_mutexes, kernel_lock;
    void *wait_cookie;
    int (*cancel_wait)(struct m1_task *);
    uint8_t state, owns_stack;
} m1_task;
_Static_assert(offsetof(m1_task,switch_state)==0,"task switch descriptor offset");

typedef struct m1_task_spec {
    uint32_t attributes, entry, exinf, priority; /* public priority1..32 */
    size_t stack_bytes;
    void *stack_buffer; /* USER_STACK: exclusive live storage,8-byte aligned.
                        * Within kernel heap: exact live allocation>=stack_bytes.
                        * Caller retains ownership/lifetime through deletion. */
} m1_task_spec;

typedef struct m1_task_kernel {
    m1_task *tasks;
    size_t count;
    m1_heap *heap;
    m1_ready_queue ready;
    uint32_t free_head, free_tail, return_trampoline;
    uintptr_t bootstrap_base, bootstrap_top;
} m1_task_kernel;

/* Portable policy layer. Init requires fresh/empty objects, disjoint manager,
 * pool and heap metadata/arena. Reinitialization of live state is not a reset.
 * Caller excludes concurrent mutations. Full frames
 * initialize all19 words by our policy; only five have a factory seed oracle.
 * On a64-bit host the32-bit switch pointer is only a layout/model value;
 * context switching is supported only by the separately compiled ARM runtime.
 */
int m1_task_core_init(m1_task_kernel*,m1_task*,size_t,m1_heap*,uint32_t trampoline);
int m1_task_core_create(m1_task_kernel*,const m1_task_spec*);
int m1_task_core_start(m1_task_kernel*,uint32_t id,uint32_t argument,const m1_task *current);
int m1_task_core_delete(m1_task_kernel*,uint32_t id,const m1_task *current);
int m1_task_core_terminate(m1_task_kernel*,uint32_t id,const m1_task *current);
int m1_task_core_rotate(m1_task_kernel*,m1_task *current);
/* Own IPC bridge: preserve continuation while leaving/rejoining READY. */
int m1_task_core_wait(m1_task_kernel*,m1_task*);
int m1_task_core_wake(m1_task_kernel*,m1_task*);
int m1_task_core_begin_retire(m1_task_kernel*,m1_task *current);
/* Must physically run on a separate bootstrap stack before calling this. */
int m1_task_core_finish_retire(m1_task_kernel*,m1_task*,int delete_task);
m1_task *m1_task_core_lookup(m1_task_kernel*,uint32_t id);
m1_task *m1_task_core_next(m1_task_kernel*);
int m1_task_core_validate(const m1_task_kernel*);

/* Single-core privileged ARM SVC runtime; IRQ/FIQ critical sections, actual
 * dispatch and noreturn self-exit. Init/run require initialized platform stacks
 * and excluded IRQ/FIQ, no current task or IRQ depth, separate bootstrap memory.
 * Runtime init is single-use; a second init is rejected even before first run.
 * This does not install vectors/enable peripherals or implement waits/mutexes.
 */
extern m1_task_kernel *m1_task_active_kernel;
extern volatile int m1_task_fault_code;
int m1_task_runtime_init(m1_task_kernel*,m1_task*,size_t,m1_heap*,void*,size_t);
int m1_task_create(const m1_task_spec*);
int m1_task_start(uint32_t id,uint32_t argument);
int m1_task_delete(uint32_t id);
int m1_task_terminate(uint32_t id);
int m1_task_yield(void);
_Noreturn void m1_task_run(void);
_Noreturn void m1_task_exit(void);
_Noreturn void m1_task_exit_delete(void);
_Noreturn void m1_task_return_trampoline(void);
#endif
