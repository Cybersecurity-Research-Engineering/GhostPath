from __future__ import annotations
import argparse,json,sys
from collections import deque
from pathlib import Path
MAX_BYTES=5_000_000
MAX_NODES=20_000
MAX_EDGES=100_000
MAX_DEPTH=32

def load(path):
 raw=Path(path).read_bytes()
 if len(raw)>MAX_BYTES:raise ValueError(f"{path}: exceeds 5 MB")
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise ValueError(f"duplicate JSON key: {k}")
   d[k]=v
  return d
 obj=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(f"invalid number: {x}")))
 if not isinstance(obj,dict):raise ValueError(f"{path}: expected object")
 return obj

def analyze(graph,start,targets,max_depth=8):
 nodes,edges=graph.get("nodes"),graph.get("edges")
 if not isinstance(nodes,list) or not isinstance(edges,list):raise ValueError("nodes and edges must be arrays")
 if len(nodes)>MAX_NODES or len(edges)>MAX_EDGES:raise ValueError("graph exceeds configured size limits")
 if not isinstance(start,str) or not isinstance(targets,list) or any(not isinstance(x,str) for x in targets):raise ValueError("start and targets have invalid types")
 if not 1<=max_depth<=MAX_DEPTH:raise ValueError(f"max_depth must be between 1 and {MAX_DEPTH}")
 ids=set()
 for i,n in enumerate(nodes):
  if not isinstance(n,dict) or not isinstance(n.get("id"),str) or not n["id"]:raise ValueError(f"nodes[{i}] requires id")
  if n["id"] in ids:raise ValueError("duplicate node id")
  ids.add(n["id"])
 if start not in ids or any(t not in ids for t in targets):raise ValueError("start and every target must exist in nodes")
 adjacency={k:[] for k in ids}
 for i,e in enumerate(edges):
  if not isinstance(e,dict) or not isinstance(e.get("from"),str) or not isinstance(e.get("to"),str):raise ValueError(f"edges[{i}] requires from/to")
  if e["from"] not in ids or e["to"] not in ids:raise ValueError(f"edges[{i}] references unknown node")
  if not isinstance(e.get("permission"),str) or not e["permission"]:raise ValueError(f"edges[{i}] requires permission label")
  adjacency[e["from"]].append(e)
 for value in adjacency.values():value.sort(key=lambda x:(x["to"],x["permission"],str(x.get("evidence_ref",""))))
 found=[];queue=deque([(start,[start],[])])
 while queue:
  current,path,proof=queue.popleft()
  if current in targets and current!=start:
   found.append({"nodes":path,"edges":proof,"evidence_complete":all(e.get("evidence_ref") for e in proof)})
   continue
  if len(proof)>=max_depth:continue
  for edge in adjacency[current]:
   nxt=edge["to"]
   if nxt not in path:queue.append((nxt,path+[nxt],proof+[{"from":current,"to":nxt,"permission":edge["permission"],"evidence_ref":edge.get("evidence_ref")}]))
  if len(found)>=1000:break
 return {"schema_version":"1.0","mode":"offline_explicit_relationships_only","network_activity":False,"start":start,"targets":targets,"max_depth":max_depth,"candidate_paths":found,"limitations":["A graph path is a modeled permission relationship, not proof of compromise or exploitability.","Only supplied edges are considered; missing data can hide paths.","Evidence references are identifiers supplied by the input and are not authenticated by GhostPath."]}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--graph",required=True);p.add_argument("--start",required=True);p.add_argument("--target",action="append",required=True);p.add_argument("--max-depth",type=int,default=8);p.add_argument("--out");a=p.parse_args()
 try:
  s=json.dumps(analyze(load(a.graph),a.start,a.target,a.max_depth),indent=2,sort_keys=True)+"\\n"
  if a.out:Path(a.out).write_text(s,encoding="utf-8")
  else:print(s,end="")
  return 0
 except (OSError,ValueError,json.JSONDecodeError) as e:print(f"ghostpath: refused: {e}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
