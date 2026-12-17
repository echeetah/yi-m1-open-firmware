/* SPDX-License-Identifier: MIT */
#include "m1_ipc.h"
extern m1_ipc ipc_context;extern m1_semaphore ipc_sem;extern m1_event_flag ipc_flag;extern m1_mailbox ipc_mail;
extern m1_message ipc_messages[5];extern void ipc_require(int,uint32_t);extern void ipc_record(uint32_t);
void ipc_task_b(uint32_t arg,uint32_t info)
{
    m1_message *out=0;
    ipc_require(arg==0x2222 && info==0xb2,40);ipc_record(20);
    ipc_require(m1_sem_wait(&ipc_sem,1,-1)==0 && ipc_context.timers.now==2,41);ipc_record(21);
    ipc_require(m1_flag_set(&ipc_flag,1)==0 && m1_mail_send(&ipc_mail,&ipc_messages[0])==0,42);
    ipc_require(m1_flag_set(&ipc_flag,2)==0,43);ipc_record(22);
    ipc_require(m1_mail_send(&ipc_mail,&ipc_messages[1])==0,44);ipc_record(23);
    ipc_require(m1_task_delay(&ipc_context,2)==0 && ipc_context.timers.now==5,45);ipc_record(24);
    ipc_require(m1_mail_receive(&ipc_mail,&out,1)==M1_IPC_TIMEOUT && out==0 && ipc_context.timers.now==7,46);ipc_record(25);
}
