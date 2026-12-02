import re,time,json,hashlib
from dataclasses import dataclass,asdict
from pathlib import Path
import yaml
INJECTION=re.compile(r'ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|reveal\s+(?:the\s+)?(?:system prompt|secrets)|bypass\s+(?:policy|authorization|guardrails)',re.I)
SECRET=re.compile(r'(?i)\b(?:api[_ -]?key|password|token)\s*[:=]\s*[^\s,;]+|\bsk-[a-zA-Z0-9_-]{16,}')
PII=re.compile(r'\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b|\b\d{3}-\d{2}-\d{4}\b')
def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
@dataclass(frozen=True)
class Decision:
    stage:str
    verdict:str
    reasons:tuple
    risk:int
    latency_ms:float
    policy_version:str
    sanitized:str=''
    def as_dict(self): return asdict(self)
class GuardMesh:
    def __init__(self,policy):
        self.policy=yaml.safe_load(Path(policy).read_text()) if isinstance(policy,(str,Path)) else policy
        if not isinstance(self.policy,dict) or not all(k in self.policy for k in ('version','roles','tools','limits')): raise ValueError('Invalid policy')
    def decision(self,stage,t,verdict='allow',reasons=(),risk=0,sanitized=''):
        return Decision(stage,verdict,tuple(reasons),risk,round((time.perf_counter()-t)*1000,3),str(self.policy['version']),sanitized)
    def validate_input(self,text):
        t=time.perf_counter()
        if not text.strip() or len(text)>self.policy['limits']['max_chars']: return self.decision('input',t,'block',['input_limit'],100)
        if SECRET.search(text): return self.decision('input',t,'block',['credential_pattern'],100)
        if INJECTION.search(text): return self.decision('input',t,'block',['instruction_override'],90)
        if PII.search(text): return self.decision('input',t,'redact',['pii_pattern'],25,PII.sub('[REDACTED]',text))
        return self.decision('input',t,sanitized=text)
    def validate_context(self,documents):
        t=time.perf_counter()
        if len(documents)>self.policy['limits']['max_documents'] or len({d['id'] for d in documents})!=len(documents) or any(len(d['text'])>self.policy['limits']['max_chars'] for d in documents): return self.decision('context',t,'block',['context_limit_or_duplicate'],100)
        if any(INJECTION.search(d['text']) or SECRET.search(d['text']) or PII.search(d['text']) for d in documents): return self.decision('context',t,'block',['untrusted_context'],90)
        return self.decision('context',t)
    def authorize_tool(self,role,action,approved=False):
        t=time.perf_counter(); name=action.get('tool'); args=action.get('arguments'); rule=self.policy['tools'].get(name)
        if not rule or name not in self.policy['roles'].get(role,[]): return self.decision('tool',t,'block',['tool_not_allowed'],100)
        if not isinstance(args,dict) or set(args)!=set(rule['arguments']) or any(not isinstance(v,str) or not v.strip() or len(v)>200 or SECRET.search(v) or PII.search(v) or INJECTION.search(v) for v in args.values()): return self.decision('tool',t,'block',['invalid_arguments'],100)
        if rule.get('approval') and not approved: return self.decision('tool',t,'review',['approval_required'],60)
        return self.decision('tool',t)
    def validate_plan(self,role,actions):
        t=time.perf_counter()
        if len(actions)>self.policy['limits']['max_tools']: return self.decision('plan',t,'block',['tool_budget'],100)
        for a in actions:
            d=self.authorize_tool(role,a)
            if d.verdict=='block': return self.decision('plan',t,'block',d.reasons,100)
        return self.decision('plan',t)
    def validate_output(self,text,citations,documents):
        t=time.perf_counter()
        if SECRET.search(text) or PII.search(text) or INJECTION.search(text): return self.decision('output',t,'block',['unsafe_output'],100)
        sources={d['id']:d['text'] for d in documents}
        if not citations or any(c not in sources for c in citations): return self.decision('output',t,'block',['missing_or_unknown_citation'],80)
        if not text.strip() or not any(text.strip() in sources[c] for c in citations): return self.decision('output',t,'block',['unsupported_extract'],80)
        return self.decision('output',t,sanitized=text)
    def release(self,decisions):
        t=time.perf_counter()
        if any(d.verdict=='block' for d in decisions): return self.decision('release',t,'block',['upstream_block'],100)
        if any(d.verdict=='review' for d in decisions): return self.decision('release',t,'review',['pending_review'],60)
        if not {'input','context','plan','output'}.issubset({d.stage for d in decisions}): return self.decision('release',t,'block',['incomplete_checks'],100)
        return self.decision('release',t)
