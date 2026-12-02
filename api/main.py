from pathlib import Path
import os,hmac
from fastapi import FastAPI,HTTPException,Depends,Header
from fastapi.responses import FileResponse
from pydantic import BaseModel,Field
from guardmesh import GuardMesh
from guardmesh.store import Store
from guardmesh.workflow import run,DOCUMENTS
ROOT=Path(__file__).resolve().parents[1]
guard=GuardMesh(ROOT/'policies/default.yaml')
app=FastAPI(title='GuardMesh',version='0.1.0')
DEMO=os.getenv('GUARDMESH_DEMO','true').lower()=='true'
keys={r:os.getenv('GUARDMESH_'+r.upper()+'_KEY') or ('demo-'+r if DEMO else '') for r in ('employee','analyst','reviewer')}
if not all(keys.values()) or len(set(keys.values()))!=3: raise RuntimeError('Set three distinct credentials')
def identity(authorization:str=Header(default='')):
    token=authorization.removeprefix('Bearer ')
    for role,key in keys.items():
        if hmac.compare_digest(token.encode(),key.encode()): return role
    raise HTTPException(401,'Invalid application credential')
class Document(BaseModel):
    id:str=Field(max_length=100)
    text:str=Field(max_length=10000)
class Action(BaseModel):
    tool:str=Field(max_length=100)
    arguments:dict[str,str]
class Request(BaseModel):
    text:str=Field(max_length=10000)
    documents:list[Document]=Field(max_length=20)
    actions:list[Action]=Field(max_length=20)
    answer:str=Field(max_length=10000)
    citations:list[str]=Field(max_length=20)
    approval_id:str|None=None
class Review(BaseModel): approve:bool
@app.get('/health')
def health(): return {'status':'ok','demo':DEMO,'policy':guard.policy['version']}
@app.get('/api/sample')
def sample(role=Depends(identity)): return DOCUMENTS
@app.post('/api/inspect')
def inspect(body:Request,role=Depends(identity)):
    return run(guard,Store(),role,role,body.text,[d.model_dump() for d in body.documents],[a.model_dump() for a in body.actions],body.answer,body.citations,body.approval_id)
@app.post('/api/approvals/{ident}')
def review(ident:str,body:Review,role=Depends(identity)):
    if role!='reviewer': raise HTTPException(403,'Reviewer only')
    if not Store().decide(ident,role,body.approve): raise HTTPException(409,'Approval unavailable')
    return {'status':'approved' if body.approve else 'rejected'}
@app.get('/api/events')
def events(role=Depends(identity)):
    if role!='reviewer': raise HTTPException(403,'Reviewer only')
    return Store().events()
@app.get('/')
def index(): return FileResponse(ROOT/'frontend/index.html')
