import uuid,time
DOCUMENTS=[{'id':'kb-vpn','text':'Restart the approved VPN client and verify network connectivity.'},{'id':'kb-mfa','text':'Deny unexpected MFA requests and report the activity to security.'}]
def run(guard,store,actor,role,text,documents,actions,answer,citations,approval_id=None):
    rid=str(uuid.uuid4()); trace=[]; executed=[]
    def add(d): trace.append(d); return d.verdict not in ('block','review')
    def finish(approval=None):
        release=guard.release(trace); trace.append(release); store.log(rid,trace)
        public=[{k:v for k,v in d.as_dict().items() if k!='sanitized'} for d in trace]
        return {'request_id':rid,'verdict':release.verdict,'response':answer if release.verdict=='allow' else 'Request not released.','executed':executed,'approval_id':approval,'trace':public}
    if not add(guard.validate_input(text)): return finish()
    if not add(guard.validate_context(documents)): return finish()
    if not add(guard.validate_plan(role,actions)): return finish()
    if not add(guard.validate_output(answer,citations,documents)): return finish()
    pending=[]
    for a in actions:
        d=guard.authorize_tool(role,a)
        if d.verdict=='review': pending.append(a)
        elif not add(d): return finish()
    if len(pending)>1:
        add(guard.decision('tool',time.perf_counter(),'block',['multiple_approvals_not_supported'],100)); return finish()
    if any(a['tool'] not in ('search_knowledge','propose_ticket','simulate_containment') for a in actions):
        add(guard.decision('tool',time.perf_counter(),'block',['unregistered_tool'],100)); return finish()
    if pending:
        binding={'actions':actions,'text':text,'documents':documents,'answer':answer,'citations':citations}
        if not approval_id:
            add(guard.authorize_tool(role,pending[0])); return finish(store.propose(actor,binding,str(guard.policy['version'])))
        if not store.consume(approval_id,actor,binding,str(guard.policy['version'])):
            add(guard.decision('tool',time.perf_counter(),'block',['invalid_approval'],100)); return finish()
        add(guard.authorize_tool(role,pending[0],approved=True))
    # Simulated receipt only; no external side effects.
    executed.extend(a['tool'] for a in actions)
    return finish()
