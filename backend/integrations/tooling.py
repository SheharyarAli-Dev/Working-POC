import os
import shutil
import sys
import importlib.util
import subprocess
from functools import lru_cache
from pathlib import Path


def resolve_terraform():
    configured = os.environ.get("ASENT_TERRAFORM_BIN")
    if configured:
        candidate = Path(configured)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    on_path = shutil.which("terraform")
    if on_path:
        return on_path
    user_local = Path.home() / ".local" / "bin" / "terraform"
    if user_local.is_file() and os.access(user_local, os.X_OK):
        return str(user_local)
    return None

@lru_cache(maxsize=1)
def strace_status(path):
    if not path:return False,'strace not installed'
    try:
        p=subprocess.run([path,'-o','/dev/null','true'],capture_output=True,text=True,timeout=3)
        return p.returncode==0,p.stderr[-700:] if p.returncode else None
    except Exception as e:return False,str(e)

def availability():
    out={}
    for name in ('git','strace','docker','podman','terraform','checkov','bandit','semgrep','ollama','bpftrace'):
        path=resolve_terraform() if name=='terraform' else shutil.which(name)
        out[name]={'available':bool(path),'path':path}
        if not path:
            out[name]['reason']=f'{name} not found on PATH'
    for name in ('docker','podman'):
        if out[name]['available']:
            try:
                p=subprocess.run([name,'info'],capture_output=True,text=True,timeout=20)
                out[name]['available']=p.returncode==0
                out[name]['reason']=None if p.returncode==0 else (p.stderr[-300:] or f'{name} info exited with status {p.returncode}')
            except Exception as e:out[name]['available']=False;out[name]['reason']=str(e) or type(e).__name__
    if importlib.util.find_spec('bandit') is not None:out['bandit']={'available':True,'path':sys.executable+' -m bandit','backend':'Python module in active interpreter'}
    out['strace']['installed']=bool(out['strace']['path'])
    out['strace']['available'],out['strace']['reason']=strace_status(out['strace']['path'])
    return out

def optional_scan(tool,path):
    binary=resolve_terraform() if tool=='terraform' else shutil.which(tool)
    if not binary:return {'available':False,'tool':tool,'reason':'Optional backend unavailable'}
    commands={'checkov':[binary,'-d',str(path),'--framework','terraform','--output','json','--quiet','--skip-download'], 'terraform':[binary,'fmt','-check','-recursive',str(path)]}
    try:
        p=subprocess.run(commands[tool],capture_output=True,text=True,timeout=40)
        return {'available':True,'tool':tool,'exit_code':p.returncode,'stdout':p.stdout[:30000],'stderr':p.stderr[:2000],'claim':'format check only' if tool=='terraform' else 'candidate scanner evidence'}
    except Exception as e:return {'available':False,'tool':tool,'reason':str(e)}
