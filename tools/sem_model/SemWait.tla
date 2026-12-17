----------------------------- MODULE SemWait -----------------------------
EXTENDS Naturals, Integers, Sequences, FiniteSets, TLC
CONSTANTS Attrs, P1, P2, Maximum, SignalBudget, LastTick
Priorities == <<P1,P2>>
VARIABLE v
Tasks == 1..2
Bypass == Attrs \in {2,3}
Priority == Attrs \in {1,3}
Remove(q,t) == SelectSeq(q,LAMBDA x: x # t)
RECURSIVE InsertTask(_,_)
InsertTask(q,t) == IF Len(q)=0 THEN <<t>> ELSE
    IF Priorities[t]<Priorities[Head(q)] THEN <<t>> \o q
    ELSE <<Head(q)>> \o InsertTask(Tail(q),t)
RECURSIVE InsertTimer(_,_,_)
InsertTimer(q,t,d) == IF Len(q)=0 THEN <<t>> ELSE
    IF d[t]<d[Head(q)] THEN <<t>> \o q
    ELSE <<Head(q)>> \o InsertTimer(Tail(q),t,d)
Finish(s,t,result) == [s EXCEPT
    !.phase[t] = IF result="Killed" THEN "Dead" ELSE "Ready",
    !.deadline[t] = 0, !.outcome[t] = result, !.finishes[t] = @+1,
    !.queue = Remove(@,t), !.timers = Remove(@,t)]
RECURSIVE ScanSeq(_,_)
ScanSeq(s,q) == IF Len(q)=0 THEN s ELSE
    LET t == Head(q) IN
    IF s.request[t]<=s.count THEN
        ScanSeq(Finish([s EXCEPT !.count=@-s.request[t],
            !.granted=@+s.request[t]],t,"Success"),Tail(q))
    ELSE IF Bypass THEN ScanSeq(s,Tail(q)) ELSE s
Scan(s) == ScanSeq(s,s.queue)
Release(s,t,result) == LET n == Finish(s,t,result) IN
    IF Bypass THEN n ELSE Scan(n)
Init == v = [live |-> TRUE, count |-> 0, added |-> 0, granted |-> 0,
    now |-> 0, drain |-> FALSE,
    phase |-> [t \in Tasks |-> "Idle"], request |-> [t \in Tasks |-> 0],
    deadline |-> [t \in Tasks |-> 0], outcome |-> [t \in Tasks |-> "None"],
    finishes |-> [t \in Tasks |-> 0], resumes |-> [t \in Tasks |-> 0],
    queue |-> <<>>, timers |-> <<>>]
Wait(t,request,timeout) ==
    /\ ~v.drain /\ v.live /\ v.phase[t]="Idle"
    /\ LET immediate == IF Len(v.queue)=0 THEN TRUE ELSE
               Bypass \/ (Priority /\ Priorities[t]<Priorities[Head(v.queue)])
           n == [v EXCEPT !.request[t]=request]
           d == [v.deadline EXCEPT ![t]=IF timeout=-1 THEN 0 ELSE v.now+timeout+1]
       IN v' = IF immediate /\ request<=v.count THEN
           [n EXCEPT !.count=@-request, !.granted=@+request,
               !.phase[t]="Ready", !.outcome[t]="Success", !.finishes[t]=1]
           ELSE [n EXCEPT !.phase[t]="Wait", !.deadline=d,
               !.queue=IF Priority THEN InsertTask(@,t) ELSE Append(@,t),
               !.timers=IF timeout=-1 THEN @ ELSE InsertTimer(@,t,d)]
Signal(amount) == /\ ~v.drain /\ v.live
    /\ v.added+amount<=SignalBudget /\ amount<=Maximum-v.count
    /\ v'=Scan([v EXCEPT !.count=@+amount, !.added=@+amount])
Delete == /\ ~v.drain /\ v.live
    /\ v' = [v EXCEPT !.live=FALSE,
        !.phase=[t \in Tasks |-> IF v.phase[t]="Wait" THEN "Ready" ELSE v.phase[t]],
        !.deadline=[t \in Tasks |-> 0],
        !.outcome=[t \in Tasks |-> IF v.phase[t]="Wait" THEN "Deleted" ELSE v.outcome[t]],
        !.finishes=[t \in Tasks |-> IF v.phase[t]="Wait" THEN v.finishes[t]+1 ELSE v.finishes[t]],
        !.queue= <<>>, !.timers= <<>>]
Terminate(t) == /\ ~v.drain /\ v.phase[t] \notin {"Dead","Returned"}
    /\ v'=IF v.phase[t]="Wait" THEN Release(v,t,"Killed")
           ELSE [v EXCEPT !.phase[t]="Dead"]
Resume(t) == /\ ~v.drain /\ v.phase[t]="Ready"
    /\ v'=[v EXCEPT !.phase[t]="Returned", !.resumes[t]=@+1]
Tick == /\ ~v.drain /\ v.now<LastTick
    /\ v'=[v EXCEPT !.now=@+1, !.drain=TRUE]
Expire == /\ v.drain /\ Len(v.timers)>0
    /\ v.deadline[Head(v.timers)]<=v.now
    /\ v'=Release(v,Head(v.timers),"Timeout")
TickEnd == /\ v.drain
    /\ (IF Len(v.timers)=0 THEN TRUE ELSE v.deadline[Head(v.timers)]>v.now)
    /\ v'=[v EXCEPT !.drain=FALSE]
Next == (\E t \in Tasks, request \in 1..Maximum, timeout \in {-1,1,2}: Wait(t,request,timeout))
    \/ (\E amount \in 1..Maximum: Signal(amount)) \/ Delete
    \/ (\E t \in Tasks: Terminate(t) \/ Resume(t)) \/ Tick \/ Expire \/ TickEnd
SeqSet(q) == {q[i]: i \in 1..Len(q)}
CounterConservation == v.count \in 0..Maximum /\ v.count+v.granted=v.added
QueueConsistency == SeqSet(v.queue)={t \in Tasks: v.phase[t]="Wait"}
    /\ Len(v.queue)=Cardinality(SeqSet(v.queue))
TimerConsistency == SeqSet(v.timers)={t \in Tasks: v.phase[t]="Wait" /\ v.deadline[t]>0}
    /\ Len(v.timers)=Cardinality(SeqSet(v.timers))
DeletedObjectLifetime == ~v.live => Len(v.queue)=0
ExactlyOnceFinishResume == \A t \in Tasks:
    v.finishes[t] \in 0..1 /\ v.resumes[t] \in 0..1 /\ v.resumes[t]<=v.finishes[t]
ReadyHasResult == \A t \in Tasks: v.phase[t] \in {"Ready","Returned"} => v.outcome[t]#"None"
TimerOrder == \A i \in 1..(Len(v.timers)-1): v.deadline[v.timers[i]]<=v.deadline[v.timers[i+1]]
PriorityOrder == Priority => \A i \in 1..(Len(v.queue)-1): Priorities[v.queue[i]]<=Priorities[v.queue[i+1]]
ReleaseProgress == ~v.drain /\ Len(v.queue)>0 =>
    IF Bypass THEN \A t \in SeqSet(v.queue): v.request[t]>v.count
    ELSE v.request[Head(v.queue)]>v.count
=============================================================================
