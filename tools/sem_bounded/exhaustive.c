/* SPDX-License-Identifier: MIT
 * Concrete exhaustive driver for exactly the same C harness and assertions.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
static unsigned choices[5+2*STEPS],cursor;
static unsigned long scenarios,assertions;
unsigned nondet_uint(void) {assert(cursor<sizeof choices/sizeof choices[0]);return choices[cursor++];}
static void property(int value,const char *label) {
 ++assertions;if(!value){unsigned i;fprintf(stderr,"FAIL %s choices",label);for(i=0;i<sizeof choices/sizeof choices[0];i++)fprintf(stderr," %u",choices[i]);fputc('\n',stderr);abort();}
}
#define __CPROVER_assume(e) assert(e)
#define __CPROVER_assert(e,l) property(e,l)
#define main sem_scenario
#include "harness.c"
#undef main
int main(void) {
 unsigned attr,r0,r1,d0,d1,seq,limit=1,k;
 for(k=0;k<STEPS;k++)limit*=6;
 for(attr=0;attr<8;attr++)for(d0=1;d0<=2;d0++)for(r0=1;r0<=3;r0++)
 for(d1=0;d1<=2;d1++)for(r1=1;r1<=3;r1++)for(seq=0;seq<limit;seq++) {
  unsigned encoded=seq;choices[0]=attr;choices[1]=d0;choices[2]=r0;choices[3]=d1;choices[4]=r1;
  for(k=0;k<STEPS;k++){unsigned e=encoded%6;encoded/=6;choices[5+2*k]=e<2?0:e-1;choices[6+2*k]=e==1?2:1;}
  cursor=0;sem_scenario();++scenarios;
 }
 printf("{\"status\":\"passed\",\"steps\":%u,\"scenarios\":%lu,\"assertions\":%lu,\"scope\":\"concrete exhaustive actual portable C, serialized API events, no CPU execution\"}\n",STEPS,scenarios,assertions);
 return 0;
}
