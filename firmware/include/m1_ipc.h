/* SPDX-License-Identifier: MIT */
#ifndef M1_IPC_H
#define M1_IPC_H
#include "m1_task.h"
#include "m1_timer.h"
enum {M1_IPC_BLOCKED=1,M1_IPC_OVERFLOW=-43,M1_IPC_TIMEOUT=-50,
      M1_IPC_DELETED=-51,M1_IPC_RELEASED=-49,M1_IPC_MULTIWAIT=-41};
enum {M1_IPC_FIFO=0,M1_IPC_TASK_PRIORITY=1,M1_SEM_BYPASS=2,
      M1_FLAG_MULTI=8,M1_FLAG_OR=1,M1_FLAG_CLEAR=0x10,M1_FLAG_BIT_CLEAR=0x20,
      M1_MAIL_PRIORITY=2};
struct m1_ipc;struct m1_wait_queue;
typedef struct m1_message {
    struct m1_message *next;
    int32_t priority;
    void *payload;
    const void *owner; /* own queued-membership guard; not vendor message ABI */
} m1_message;
typedef struct m1_wait_slot {
    struct m1_wait_slot *next,*previous;
    struct m1_ipc *context;
    struct m1_wait_queue *queue;
    m1_task *task;
    m1_timer_event timeout;
    uint32_t request,mode;
    void *output;
    int result;
    unsigned active;
} m1_wait_slot;
typedef struct m1_wait_queue {
    struct m1_ipc *context;
    m1_wait_slot *head,*tail;
    uint32_t attributes,type;
    unsigned alive;
} m1_wait_queue;
typedef struct m1_ipc {
    m1_task_kernel *kernel;
    m1_wait_slot *slots;
    size_t count;
    m1_timer_queue timers;
    int fault;
} m1_ipc;
typedef struct {m1_wait_queue waiters;uint32_t count,maximum;} m1_semaphore;
typedef struct {m1_wait_queue waiters;uint32_t pattern;} m1_event_flag;
typedef struct {m1_wait_queue waiters;m1_message *head,*tail;} m1_mailbox;

/* Own ABI, fixed caller-owned objects/slots; no vendor syscalls or hidden
 * allocations. Init requires fresh disjoint live objects, never reinit active
 * storage. All core operations require caller serialization. Object, slot,
 * message and output pointers must remain accessible through their lifetime.
 * Successful send transfers exclusive message ownership to queue/receiver;
 * receiver owns it after dequeue/direct handoff. No delivered-alias tracking.
 * timeout=-1 forever,0 poll,positive timeout expires at now+timeout+1.
 * Delay0 is a blocking one-tick delay. Numeric object IDs are not implemented.
 */
int m1_ipc_init(m1_ipc*,m1_task_kernel*,m1_wait_slot*,size_t,uint64_t now);
int m1_sem_init(m1_ipc*,m1_semaphore*,uint32_t attributes,uint32_t count,uint32_t maximum);
int m1_flag_init(m1_ipc*,m1_event_flag*,uint32_t attributes,uint32_t pattern);
int m1_mailbox_init(m1_ipc*,m1_mailbox*,uint32_t attributes);
void m1_message_init(m1_message*,int32_t priority,void *payload);
int m1_sem_take_core(m1_semaphore*,m1_task*,uint32_t count,int32_t timeout);
int m1_sem_give_core(m1_semaphore*,uint32_t count);
int m1_flag_wait_core(m1_event_flag*,m1_task*,uint32_t pattern,uint32_t mode,uint32_t *result,int32_t timeout);
int m1_flag_set_core(m1_event_flag*,uint32_t bits);
int m1_flag_clear_core(m1_event_flag*,uint32_t retain_mask);
int m1_mail_send_core(m1_mailbox*,m1_message*);
int m1_mail_receive_core(m1_mailbox*,m1_task*,m1_message **output,int32_t timeout);
int m1_wait_delete_core(m1_wait_queue*);
int m1_delay_core(m1_ipc*,m1_task*,int32_t delay);
int m1_ipc_tick_core(m1_ipc*);
int m1_ipc_validate(const m1_ipc*);
/* Runtime wrappers execute actual blocking/resume and deferred IRQ wakeup. */
int m1_sem_wait(m1_semaphore*,uint32_t count,int32_t timeout);
int m1_sem_signal(m1_semaphore*,uint32_t count);
int m1_flag_wait(m1_event_flag*,uint32_t pattern,uint32_t mode,uint32_t *result,int32_t timeout);
int m1_flag_set(m1_event_flag*,uint32_t bits);
int m1_flag_clear(m1_event_flag*,uint32_t retain_mask);
int m1_mail_send(m1_mailbox*,m1_message*);
int m1_mail_receive(m1_mailbox*,m1_message **output,int32_t timeout);
int m1_wait_delete(m1_wait_queue*);
int m1_task_delay(m1_ipc*,int32_t delay);
int m1_ipc_tick(m1_ipc*);
#endif
