/* SPDX-License-Identifier: MIT
 * Actual timer.c: all signed32 delays and uint64 initial clocks, one event.
 * Cancellation/IRQ/task switching are separate obligations.
 */
#include "m1_timer.h"
extern uint64_t nondet_u64(void);
extern int32_t nondet_i32(void);
int main(void)
{
    m1_timer_queue queue;m1_timer_event event;
    uint64_t now=nondet_u64();int32_t delay=nondet_i32();int result;
    m1_timer_init(&queue,now);m1_timer_event_init(&event);
    result=m1_timer_after(&queue,&event,delay,0,0);
    if(delay < -1) {
        __CPROVER_assert(result==M1_TIMER_BAD_PARAMETER && queue.count==0 && event.owner==0,"invalid delay rejected without insertion");
    }else if(delay == -1) {
        __CPROVER_assert(result==0 && queue.count==0 && event.owner==0,"forever delay has no queued event");
    }else {
        __CPROVER_assert(result==0 && queue.count==1 && event.owner==&queue,"finite delay inserted exactly once");
        __CPROVER_assert(event.deadline==now+(uint32_t)delay+UINT64_C(1),"relative deadline exact modulo64 including wrap");
    }
    __CPROVER_assert(queue.now==now,"insertion does not advance time");
    __CPROVER_assert(m1_timer_validate(&queue)==0,"resulting queue remains valid");
    return 0;
}
