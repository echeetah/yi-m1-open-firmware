#!/usr/bin/env python3
"""Finite reference model derived from raw factory contracts, not own C code.
Atomic APIs; Tick drain is serialized. See README for exact assumptions.
"""
from collections import deque, Counter
from dataclasses import dataclass, replace, asdict
from pathlib import Path
import argparse, hashlib, json, platform

@dataclass(frozen=True)
class State:
    attrs: int
    pri: tuple
    live: bool = True
    count: int = 0
    added: int = 0
    granted: int = 0
    now: int = 0
    drain: bool = False
    phase: tuple = ('Idle', 'Idle')
    request: tuple = (0, 0)
    deadline: tuple = (0, 0)
    outcome: tuple = ('None', 'None')
    finishes: tuple = (0, 0)
    resumes: tuple = (0, 0)
    queue: tuple = ()
    timers: tuple = ()

MAXIMUM, SIGNAL_BUDGET, LAST_TICK = 3, 4, 3

def put(t, i, v):
    return t[:i] + (v,) + t[i + 1:]

def finish(s, t, outcome, mutant=''):
    assert s.phase[t] == 'Wait'
    return replace(s, phase=put(s.phase, t, 'Dead' if outcome == 'Killed' else 'Ready'),
        deadline=put(s.deadline, t, 0), outcome=put(s.outcome, t, outcome),
        finishes=put(s.finishes, t, s.finishes[t] + (2 if mutant == 'double_finish' else 1)),
        queue=tuple(x for x in s.queue if x != t),
        timers=s.timers if mutant == 'stale_timer' else tuple(x for x in s.timers if x != t))

def scan(s, mutant=''):
    for t in s.queue:
        if s.request[t] <= s.count:
            s = replace(s, count=s.count-s.request[t], granted=s.granted+s.request[t])
            s = finish(s, t, 'Success', mutant)
        elif not s.attrs & 2:
            break
    return s

def edges(s, mutant=''):
    if s.drain:
        if s.timers and s.deadline[s.timers[0]] <= s.now:
            t = s.timers[0]
            n = finish(s, t, 'Timeout', mutant)
            if not s.attrs & 2 and mutant != 'no_release_rescan': n = scan(n, mutant)
            yield ('Expire', t), n
        else:
            yield ('TickEnd',), replace(s, drain=False)
        return
    if s.now < LAST_TICK:
        yield ('Tick',), replace(s, now=s.now+1, drain=True)
    for t in range(2):
        if s.phase[t] == 'Idle' and s.live:
            for request in range(1, MAXIMUM+1):
                for timeout in (-1, 1, 2):
                    immediate = not s.queue or s.attrs & 2 or s.attrs & 1 and s.pri[t] < s.pri[s.queue[0]]
                    n = replace(s, request=put(s.request,t,request))
                    if immediate and request <= s.count:
                        n=replace(n,count=s.count-request,granted=s.granted+request,
                            phase=put(s.phase,t,'Ready'),outcome=put(s.outcome,t,'Success'),finishes=put(s.finishes,t,1))
                    else:
                        q=list(s.queue)
                        position=next((i for i,x in enumerate(q) if s.pri[x]>s.pri[t]),len(q)) if s.attrs&1 else len(q)
                        q.insert(position,t)
                        deadline=0 if timeout==-1 else s.now+timeout+1
                        timers=list(s.timers)
                        if deadline:
                            pos=next((i for i,x in enumerate(timers) if s.deadline[x]>deadline),len(timers))
                            timers.insert(pos,t)
                        n=replace(n,phase=put(s.phase,t,'Wait'),deadline=put(s.deadline,t,deadline),queue=tuple(q),timers=tuple(timers))
                    yield ('Wait',t,request,timeout),n
        if s.phase[t] == 'Ready':
            yield ('Resume',t),replace(s,phase=put(s.phase,t,'Returned'),resumes=put(s.resumes,t,s.resumes[t]+1))
        if s.phase[t] not in ('Dead','Returned'):
            if s.phase[t]=='Wait':
                n=finish(s,t,'Killed',mutant)
                if not s.attrs&2 and mutant!='no_release_rescan': n=scan(n,mutant)
            else: n=replace(s,phase=put(s.phase,t,'Dead'))
            yield ('Terminate',t),n
    if s.live:
        for amount in range(1,MAXIMUM+1):
            if s.added+amount<=SIGNAL_BUDGET and amount<=MAXIMUM-s.count:
                n=scan(replace(s,count=s.count+amount,added=s.added+amount),mutant)
                yield ('Signal',amount),n
        n=replace(s,live=False)
        for t in s.queue: n=finish(n,t,'Deleted',mutant)
        yield ('Delete',),n

def violations(s):
    errors=[]
    if not 0<=s.count<=MAXIMUM or s.count+s.granted!=s.added: errors.append('CounterConservation')
    waiting={t for t in range(2) if s.phase[t]=='Wait'}
    if set(s.queue)!=waiting or len(s.queue)!=len(waiting): errors.append('QueueConsistency')
    timer_waiting={t for t in waiting if s.deadline[t]>0}
    if set(s.timers)!=timer_waiting or len(s.timers)!=len(timer_waiting): errors.append('TimerConsistency')
    if not s.live and s.queue: errors.append('DeletedObjectLifetime')
    if any(s.deadline[s.timers[i]]>s.deadline[s.timers[i+1]] for i in range(len(s.timers)-1)): errors.append('TimerOrder')
    if s.attrs&1 and any(s.pri[s.queue[i]]>s.pri[s.queue[i+1]] for i in range(len(s.queue)-1)):errors.append('PriorityOrder')
    for t in range(2):
        if s.finishes[t]>1 or s.resumes[t]>s.finishes[t] or s.resumes[t]>1:errors.append('ExactlyOnceFinishResume')
        if s.phase[t] in ('Ready','Returned') and s.outcome[t]=='None':errors.append('ReadyHasResult')
    # At completed atomic boundary no satisfiable waiter may remain under scan policy.
    if not s.drain and s.queue:
        candidates=s.queue if s.attrs&2 else s.queue[:1]
        if any(s.request[t]<=s.count for t in candidates): errors.append('ReleaseProgress')
    return errors

def dump(s):return asdict(s)
def path(states,parents,i):
    p=[]
    while parents[i] is not None:
        previous,event=parents[i];p.append({'event':event,'state':dump(states[i])});i=previous
    return {'initial':dump(states[i]),'steps':list(reversed(p))}

def explore(attrs,pri,mutant='',all_paths=False):
    initial=State(attrs,pri);states=[initial];parents=[None];ids={initial:0};todo=deque([0]);transitions=0;labels=Counter();witnesses={};fail=None
    while todo:
        i=todo.popleft();s=states[i]
        for event,n in edges(s,mutant):
            transitions+=1;labels[event[0]]+=1
            errors=violations(n)
            if n not in ids:
                ids[n]=len(states);states.append(n);parents.append((i,event));todo.append(ids[n])
            j=ids[n]
            if errors:
                fail={'violations':errors,**path(states,parents,j)};todo.clear();break
            # Representative edge for each detailed source/outcome class, plus near-boundary signal.
            category=f'{event[0]}:'+','.join(s.phase)+'>'+','.join(n.outcome)
            if event[0]=='Signal' and any(d==s.now+1 for d in s.deadline if d):category+=':one_before_expiry'
            if event[0]=='Signal' and any(o=='Timeout' for o in s.outcome):category+=':after_timeout'
            if category not in witnesses:witnesses[category]=path(states,parents,j)
    return {'attrs':attrs,'priorities':pri,'states':len(states),'transitions':transitions,'edge_counts':dict(labels),'counterexample':fail,'witnesses':witnesses}

def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--mutant',default='',choices=['','double_finish','stale_timer','no_release_rescan']);p.add_argument('--attrs',type=int);p.add_argument('--priorities',nargs=2,type=int);a=p.parse_args()
    cases=[]
    for attrs in ([a.attrs] if a.attrs is not None else range(4)):
        for pri in ([tuple(a.priorities)] if a.priorities else [(1,1),(1,2),(2,1),(2,2)]):
            case=explore(attrs,pri,a.mutant);cases.append(case);print(json.dumps({k:v for k,v in case.items() if k!='witnesses'}),flush=True)
    result={'status':'counterexample_found' if any(c['counterexample'] for c in cases) else 'passed', 'model':'finite atomic contract exploration; NOT ARM execution or C verification','mutant':a.mutant,'maximum':MAXIMUM,'signal_budget':SIGNAL_BUDGET,'clock_bound':LAST_TICK,'waits_per_task':1,'timeout_choices':[-1,1,2],'python':platform.python_version(),'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'cases':cases}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
