"""Illustrative integration using TriageAI-shaped fictional inputs, not a live connection."""
from pathlib import Path
from tempfile import TemporaryDirectory
from guardmesh import GuardMesh
from guardmesh.store import Store
from guardmesh.workflow import run,DOCUMENTS
if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        g=GuardMesh(Path(__file__).resolve().parents[1]/'policies/default.yaml')
        print(run(g,Store(Path(tmp)/'demo.db'),'employee','employee','VPN help',DOCUMENTS,[{'tool':'search_knowledge','arguments':{'query':'VPN'}}],DOCUMENTS[0]['text'],['kb-vpn']))
